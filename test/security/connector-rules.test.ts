// Connector static rules (GATEWAY-SECURITY SEC-75; GATEWAY-DESIGN §6.8, §6.9; P4b workstream WF). There is no
// src/connectors/ tree yet (it arrives with the next phase); these rules are written and self-checked now so that they
// are in force from the first connector. Connectors share the worker's isolate, so the constraints are enforced by
// reading the source: every rule below runs on lexed code (./scan-lib), comments never match, and string-literal
// contents count only where a rule says so.
//
// Rules for every file under src/connectors/ (rule names start with the letter of this list):
//  - C0 placement: a file lives in src/connectors/<id>/ and <id> is a registered connector directory (the table below
//    pins it, so adding a connector is a visible diff here);
//  - C1 imports: only src/gateway/contract (`import type` only), src/gateway/kit, src/core/errors, the connector's own
//    category dto (`import type` only), CONNECTOR-SAFE protocol modules (see below), files in its own directory, `zod`,
//    and the directory of the base connector CONNECTOR_BASES lists for it; never another connector, src/protocols/smtp,
//    `cloudflare:*`, `node:*`, another package, or any other module of src/. The specifier is resolved, so a deep
//    relative path, an aliased import, an index file, an extension suffix or `export … from` cannot hide a target;
//  - C2 banned identifiers: `fetch connect XMLHttpRequest WebSocket env process globalThis self caches navigator
//    scheduler WebAssembly Function eval Reflect Proxy importScripts` (and `global`, which nodejs_compat aliases to
//    globalThis), as a free identifier or as a quoted key (`x['fetch']`);
//  - C3 no computed `import(…)` or `require(…)`;
//  - C4 no prototype or constructor traversal: `__proto__`, `.prototype`, `.constructor`, `Object.getPrototypeOf`,
//    `Object.setPrototypeOf`, `Object.defineProperty/ies`, `Object.getOwnPropertyDescriptor(s)` (also as quoted keys);
//  - C5 no bracket access with a non-literal key (stricter than SEC-75's wording: a scanner cannot tell which values a
//    handle returned, so every computed access is refused; use `.at(i)`, iteration or `Object.entries`);
//  - C6 no `__`-prefixed export (the test-hook naming of source-scan.test.ts);
//  - C7 no `console`;
//  - C8 the module-scope rule (no random, crypto, timer or clock call evaluated at module load).
//  - C9 (added after the two independent reviews) no unicode-escaped identifier: a `\u` (four-digit or braced) that is left
//    in lexed code is an identifier escape (`fetch` IS `fetch` and typechecks), since strings, templates, regex
//    literals and comments are blanked; and no spelling that makes the lexer read a division as a regex literal (a
//    postfix `++`/`--`, a non-null `!`, a keyword-named property or a variable `of` before a `/`), which would blank
//    real code up to the next slash and hide it from every rule.
// Also added then: C1 import TARGETS (connectorImportTargets: every relative specifier names an existing .ts file in the
// scanned set) and FILE KINDS (connectorFilePathProblems: nothing but plain .ts files in plain directories under
// src/connectors/, found by a glob that also lists dotfiles); C4 bans the bare words `constructor` / `prototype` except a
// class `constructor(` declaration, and quoted or escaped keys in object patterns and literals; C5 also refuses a
// non-literal computed key inside a destructuring pattern (`const { [k]: v } = handle`).
// Separately, `cloudflare:*` imports are banned in src/connectors/, src/gateway/ and src/categories/ (CF rule).
//
// CONNECTOR-SAFE PROTOCOLS. "Connectors may import protocols" is too loose: src/protocols/ical/ical-map.ts value-imports
// the outbound gate and the config module. A protocol module is connector-safe when its TRANSITIVE VALUE-import closure
// (type-only imports are erased and do not count) stays inside BASE_CORE, the non-excluded modules of src/protocols/
// (the SMTP client and anything session-related are excluded) and BASE_PACKAGES. The membership is computed from the
// real tree and pinned below as a sorted list, so any change shows up as a diff.
import { describe, expect, it } from 'vitest';
import {
  deferredRanges, escapesRoot, importsOf, lineOf, matchingBracket, moduleRefsOf, moduleScopeViolations, MODULE_SCOPE_CALLS, resolveSpec, runRule,
  SRC_FILES, stripSource, valueImportClosure, type ModuleRef, type Violation,
} from './scan-lib';
import { enclosingOpen, lexerTripwires, resolveModuleFile, unicodeEscapeOffsets } from './scan-lib';

const FILES: ReadonlyMap<string, string> = SRC_FILES;

// ---------------------------------------------------------------------------------------------
// Pinned data

const CONNECTOR_DIR = 'src/connectors/';

/** The category each registered connector directory implements (GATEWAY-CONTRACTS C§2.4; `_template` is the P5 template). */
export const CONNECTOR_CATEGORY: ReadonlyMap<string, string> = new Map([
  ['_template', 'mail'], ['imap', 'mail'], ['icloud-mail', 'mail'], ['graph-mail', 'mail'], ['gmail-mail', 'mail'],
  ['caldav', 'calendar'], ['icloud-calendar', 'calendar'], ['google-calendar', 'calendar'], ['graph-calendar', 'calendar'],
  ['carddav', 'contacts'], ['icloud-contacts', 'contacts'],
]);

/**
 * GATEWAY-CONTRACTS C§2.4 `CONNECTOR_BASES`: a connector may import the files of the connector it is based on, and nothing
 * else under src/connectors. Mirrored here until the registry exists; the registry test of the next phase must assert
 * that this table equals the registry's (and then this test can import it).
 */
export const CONNECTOR_BASES: ReadonlyMap<string, string> = new Map([
  ['icloud-mail', 'imap'], ['icloud-calendar', 'caldav'], ['icloud-contacts', 'carddav'],
]);

/** Protocol directories connectors may use (SEC-75). src/protocols/smtp is never among them. */
const PROTOCOL_DIRS = ['imap', 'mime', 'dav', 'ical', 'vcard', 'mailrest'];

/** The src/core modules a connector-safe protocol module may value-import (transitively): pure, no gate, config or I/O. */
const BASE_CORE: ReadonlySet<string> = new Set(['address', 'content', 'crypto', 'errors', 'limits', 'retry', 'transport'].map((m) => `src/core/${m}.ts`));
/**
 * The packages allowed in a safe closure: the three P4a protocol packages plus `html-to-text`, which src/core/content.ts
 * (a base module that the mime, mailrest, vcard and ical code value-imports) imports. Without it nothing that sanitizes
 * text would be safe.
 */
const BASE_PACKAGES: ReadonlySet<string> = new Set(['fast-xml-parser', 'html-to-text', 'ical.js', 'postal-mime']);

const BANNED_IDENTIFIERS = [
  'fetch', 'connect', 'XMLHttpRequest', 'WebSocket', 'env', 'process', 'globalThis', 'self', 'caches', 'navigator', 'scheduler',
  'WebAssembly', 'Function', 'eval', 'Reflect', 'Proxy', 'importScripts', 'global',
] as const;
const PROTOTYPE_NAMES = ['getPrototypeOf', 'setPrototypeOf', 'defineProperty', 'defineProperties', 'getOwnPropertyDescriptor', 'getOwnPropertyDescriptors'] as const;
const CLOUDFLARE_BAN_DIRS = ['src/connectors/', 'src/gateway/', 'src/categories/'] as const;

// ---------------------------------------------------------------------------------------------
// Connector-safe protocols

const isExcludedProtocol = (f: string): boolean => f.startsWith('src/protocols/smtp/') || /session/i.test(f);
const allowedInClosure = (f: string): boolean => BASE_CORE.has(f) || (f.startsWith('src/protocols/') && !isExcludedProtocol(f));

/**
 * For every module of src/protocols/: null when its value-import closure stays in the allowed base, else the sorted list
 * of reasons (the frontier: a module outside the base is reported with the import chain that reached it, and not
 * expanded further).
 */
export function protocolClosureReasons(files: ReadonlyMap<string, string>): Map<string, string[] | null> {
  const out = new Map<string, string[] | null>();
  for (const entry of [...files.keys()].filter((f) => f.startsWith('src/protocols/')).sort()) {
    const c = valueImportClosure(files, entry, allowedInClosure);
    const reasons: string[] = [];
    for (const [mod, parent] of c.modules) {
      if (allowedInClosure(mod)) continue;
      if (parent === null) { reasons.push('is the SMTP client or a session module'); continue; }
      const chain = [mod];
      for (let p: string | null | undefined = parent; p !== null && p !== undefined; p = c.modules.get(p)) chain.unshift(p);
      reasons.push(`value import chain ${chain.join(' -> ')}`);
    }
    for (const [pkg, from] of c.packages) if (!BASE_PACKAGES.has(pkg)) reasons.push(`value import of package ${pkg} (in ${from})`);
    for (const [spec, from] of c.unresolved) reasons.push(`unresolvable value import ${spec} (in ${from})`);
    out.set(entry.replace(/\.ts$/, ''), reasons.length === 0 ? null : reasons.sort());
  }
  return out;
}

/** The connector-safe protocol modules (paths without `.ts`), sorted. */
export function connectorSafeProtocols(files: ReadonlyMap<string, string>): string[] {
  return [...protocolClosureReasons(files)].filter(([, r]) => r === null).map(([m]) => m).sort();
}

const SAFE_PROTOCOLS: ReadonlySet<string> = new Set(connectorSafeProtocols(FILES));

// ---------------------------------------------------------------------------------------------
// The rules

const V = (file: string, text: string, at: number, rule: string): Violation => ({ file, line: lineOf(text, at), rule });
const prevSig = (code: string, i: number): number => { let j = i - 1; while (j >= 0 && /\s/.test(code[j]!)) j--; return j; };

/** Occurrences of the identifiers `names` that are not member accesses (`x.name`, `x?.name`); `...name` is not one. */
function freeIdentifiers(code: string, names: readonly string[]): { name: string; at: number }[] {
  const re = new RegExp(`(?<![\\w$])(${names.join('|')})(?![\\w$])`, 'g');
  const out: { name: string; at: number }[] = [];
  for (const m of code.matchAll(re)) {
    const at = m.index ?? 0;
    const p = prevSig(code, at);
    if (p >= 0 && code[p] === '.' && code[p - 1] !== '.') continue;
    out.push({ name: m[1]!, at });
  }
  return out;
}

const QUOTED_KEY = (names: readonly string[]): RegExp => new RegExp(`\\[\\s*(['"\`])(${names.join('|')})\\1\\s*\\]`, 'g');

/** C1 for one reference: the violation message, or null when the import is allowed. */
function importProblem(id: string, file: string, ref: ModuleRef & { spec: string }, safe: ReadonlySet<string>): string | null {
  const { spec, typeOnly } = ref;
  if (!spec.startsWith('.')) return spec === 'zod' ? null : `C1 import of ${spec} is not allowed (only zod; no cloudflare:*, node:* or other package)`;
  if (escapesRoot(file, spec)) return `C1 import path ${spec} climbs out of the repository`;
  const last = spec.split('/').pop()!;
  if (last !== '.' && last !== '..' && /[.?#]/.test(last.replace(/\.(ts|js)$/, ''))) return `C1 import specifier ${spec} is not a plain module path`;
  if (spec.endsWith('/') && spec !== './' && spec !== '../') return `C1 import specifier ${spec} is not a plain module path`;
  const r = resolveSpec(file, spec);
  const inDir = (d: string): boolean => r === d || r.startsWith(`${d}/`);
  const own = `src/connectors/${id}`;
  const base = CONNECTOR_BASES.get(id);
  const category = CONNECTOR_CATEGORY.get(id);
  if (r === 'src/gateway/contract') return typeOnly ? null : 'C1 import of gateway/contract must be `import type` (the module holds types only)';
  if (r === 'src/gateway/kit' || r === 'src/core/errors') return null;
  if (category !== undefined && r === `src/categories/${category}/dto`) return typeOnly ? null : `C1 import of categories/${category}/dto must be \`import type\``;
  if (inDir(own)) return null;
  if (base !== undefined && inDir(`src/connectors/${base}`)) return null;
  if (inDir('src/connectors')) return `C1 import of another connector (${r})`;
  if (r.startsWith('src/protocols/')) {
    if (r.startsWith('src/protocols/smtp/')) return `C1 import of the SMTP client (${r}): sending is core-only`;
    if (/session/i.test(r)) return `C1 import of the session module ${r}`;
    if (!PROTOCOL_DIRS.some((d) => r.startsWith(`src/protocols/${d}/`))) return `C1 import of ${r} is outside the allowed protocol directories`;
    return safe.has(r) ? null : `C1 import of ${r} is outside CONNECTOR_SAFE_PROTOCOLS`;
  }
  return `C1 import of ${r} is not on the connector allowlist`;
}

/** A `[` after one of these words starts an array literal or a type, not an index access. */
const NOT_AN_ACCESS_WORDS: ReadonlySet<string> = new Set([
  'return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'new', 'delete', 'void', 'throw', 'instanceof', 'yield', 'await', 'as', 'satisfies', 'extends',
  'keyof', 'readonly', 'is', 'asserts', 'infer', 'static', 'get', 'set', 'async', 'public', 'private', 'protected', 'declare', 'abstract', 'override',
  'import', 'export', 'default', 'type', 'const', 'let', 'var',
]);

function computedAccesses(file: string, noComments: string, code: string): Violation[] {
  const v: Violation[] = [];
  for (let i = code.indexOf('['); i >= 0; i = code.indexOf('[', i + 1)) {
    const p = prevSig(code, i);
    if (p < 0) continue;
    const ch = code[p]!;
    let access: boolean;
    if (ch === '.') access = code[p - 1] === '?';
    else if (/[\w$]/.test(ch)) {
      let k = p;
      while (k >= 0 && /[\w$]/.test(code[k]!)) k--;
      access = !NOT_AN_ACCESS_WORDS.has(code.slice(k + 1, p + 1));
    } else if (ch === ')' || ch === ']') access = true;
    else if (ch === '}') access = !code.slice(p, i).includes('\n');
    else access = false;
    if (!access) continue;
    const close = matchingBracket(code, i);
    if (close < 0) continue;
    const key = noComments.slice(i + 1, close).trim();
    if (!isLiteralKey(key)) v.push(V(file, code, i, 'C5 bracket access with a non-literal key'));
  }
  return v;
}

function underscoreExports(file: string, noComments: string, code: string): Violation[] {
  const v: Violation[] = [];
  const add = (at: number): void => { v.push(V(file, code, at, 'C6 `__`-prefixed export')); };
  for (const m of code.matchAll(/(?<![\w$.])export\s+(?:declare\s+)?(?:default\s+)?(?:async\s+)?(?:abstract\s+)?(?:const|let|var|function\s*\*?|class|enum|namespace)\s+__/g)) add(m.index ?? 0);
  // `export const { __a } = o` / `export const [__a] = l`: scan the pattern up to its closing bracket.
  for (const m of code.matchAll(/(?<![\w$.])export\s+(?:const|let|var)\s*([{[])/g)) {
    const open = (m.index ?? 0) + m[0].length - 1;
    const close = matchingBracket(code, open);
    if (close > open && /(?<![\w$])__[\w$]*/.test(code.slice(open, close))) add(m.index ?? 0);
  }
  // `export { __a }`, `export { a as __b }`, `export { a as '__b' }`, `export { __a as a }`.
  for (const m of code.matchAll(/(?<![\w$.])export\s*(?:type\s*)?\{/g)) {
    const open = (m.index ?? 0) + m[0].length - 1;
    const close = matchingBracket(code, open);
    if (close > open && /(?<![\w$])__[\w$]*|['"]__/.test(noComments.slice(open, close))) add(m.index ?? 0);
  }
  for (const m of code.matchAll(/(?<![\w$.])export\s*\*\s*as\s+__/g)) add(m.index ?? 0);
  return v;
}

/** A bracket key that names a fixed property: a number or a plain quoted/backtick literal (no escape, no `${}`), or a type keyword. */
function isLiteralKey(key: string): boolean {
  return key === '' || /^-?\d+(?:\.\d+)?$/.test(key) || /^(['"])[^'"\\\n]*\1$/.test(key) || /^`[^`$\\]*`$/.test(key)
    || /^(?:number|string|symbol)$/.test(key) || /^(?:keyof|typeof)\s/.test(key);
}

/** The text before a class body's `{` is a class header: `class A`, `class A<T> extends B<T> implements I`, `class`. */
const CLASS_HEADER = /(?<![\w$.])class(?:\s+[\w$]+)?(?:\s*<[^{}]*>)?(?:\s+extends\s+[^{}]*?)?(?:\s+implements\s+[^{}]*?)?\s*$/;

/** True when the word at `at` (length `len`) is a class `constructor(` declaration: directly in a class body, followed by `(`. */
function isClassConstructorDeclaration(code: string, at: number, len: number): boolean {
  if (!code.slice(at + len).trimStart().startsWith('(')) return false;
  const open = enclosingOpen(code, at);
  return open >= 0 && code[open] === '{' && CLASS_HEADER.test(code.slice(Math.max(0, open - 400), open));
}

/**
 * C4, beyond `.constructor` / `.prototype`: the bare words `constructor` and `prototype` anywhere except a class
 * `constructor(` declaration (`const { constructor: F } = () => 0` reaches Function without a member access), and quoted
 * keys in object patterns and literals (`{ 'constructor': F }`, `{ 'prototype': p }`, `{ 'fetch': f }`), also with an
 * escape in the key (`{ 'constructor': F }` is `constructor` at runtime). A quoted key is a string that follows
 * `{`, `,`, `;` or `}` and precedes `:` or `(`; strings elsewhere (array elements, `case`, ternary arms) are not keys.
 */
function constructorWordsAndQuotedKeys(file: string, noComments: string, code: string): Violation[] {
  const v: Violation[] = [];
  for (const m of code.matchAll(/(?<![\w$])(constructor|prototype)(?![\w$])/g)) {
    const at = m.index ?? 0;
    const p = prevSig(code, at);
    if (p >= 0 && code[p] === '.' && code[p - 1] !== '.') continue;   // a member access: the `.constructor` rule reports it
    if (m[1] === 'constructor' && isClassConstructorDeclaration(code, at, m[0].length)) continue;
    v.push(V(file, code, at, `C4 prototype traversal (${m[1]} as a name)`));
  }
  const traversal = new Set<string>(['constructor', 'prototype', '__proto__', ...PROTOTYPE_NAMES]);
  const banned = new Set<string>(BANNED_IDENTIFIERS);
  for (const m of code.matchAll(/(?<=[{,;}]\s*)(['"`])([ \n]+)\1(?=\s*[:(])/g)) {
    const at = m.index ?? 0;
    const text = noComments.slice(at + 1, at + 1 + m[2]!.length);
    if (text.includes('\\')) v.push(V(file, code, at, 'C4 escaped quoted object key (an escape can spell a banned name)'));
    else if (traversal.has(text)) v.push(V(file, code, at, `C4 prototype traversal (quoted key ${text})`));
    else if (banned.has(text)) v.push(V(file, code, at, `C2 banned identifier ${text} (quoted key)`));
  }
  return v;
}

/**
 * C5 for destructuring: a computed key whose expression is not a literal, inside an object PATTERN, reads a property of
 * the value by a computed name exactly as `h[k]` does (`const { [k]: v } = handle`, `({ [k]: v } = h)`, a parameter
 * `({ [k]: v }) => v`, a `for (const { [k]: v } of xs)`, a nested `{ a: { [k]: v } }`). A computed key in an object LITERAL
 * (`{ [k]: v }` as a value or an argument) and an index signature (`{ [k: string]: V }`) are not patterns and are not flagged.
 * A brace is a pattern when it follows `const`/`let`/`var`, is the target of an assignment, is a parameter list of a
 * function (`=>` or a body follows the parentheses), or sits in a property-value or element position of such a pattern.
 */
function computedPatternKeys(file: string, noComments: string, code: string): Violation[] {
  const v: Violation[] = [];
  const patternAt = (open: number): boolean => {
    const close = matchingBracket(code, open);
    if (close < 0) return false;
    const p = prevSig(code, open);
    let k = p;
    while (k >= 0 && /[\w$]/.test(code[k]!)) k--;
    if (/^(?:const|let|var)$/.test(code.slice(k + 1, p + 1))) return true;
    if (/^\s*(?::[^;={}]*)?=(?![=>])/.test(code.slice(close + 1))) return true;
    if (p >= 0 && (code[p] === '(' || code[p] === ',')) {
      const paren = enclosingOpen(code, open);
      const pc = paren >= 0 && code[paren] === '(' ? matchingBracket(code, paren) : -1;
      if (pc > 0 && /^\s*(?:=>|\{|:[^;{}=()]*(?:\{|=>))/.test(code.slice(pc + 1))) return true;
    }
    return false;
  };
  const isPattern = (open: number): boolean => {
    let cur = open;
    for (;;) {
      if (patternAt(cur)) return true;
      const p = prevSig(code, cur);
      if (p < 0 || !':,[{'.includes(code[p]!)) return false;
      const parent = enclosingOpen(code, cur);
      if (parent < 0 || (code[parent] !== '{' && code[parent] !== '[')) return false;
      cur = parent;
    }
  };
  for (let i = code.indexOf('['); i >= 0; i = code.indexOf('[', i + 1)) {
    const p = prevSig(code, i);
    if (p < 0 || (code[p] !== '{' && code[p] !== ',')) continue;
    const close = matchingBracket(code, i);
    if (close < 0 || !/^\s*:/.test(code.slice(close + 1))) continue;
    const key = noComments.slice(i + 1, close).trim();
    if (isLiteralKey(key) || /^[\w$]+\s*:/.test(key) || /^[\w$]+\s+in\s/.test(key)) continue;   // literal; index signature; mapped type
    const open = enclosingOpen(code, i);
    if (open >= 0 && code[open] === '{' && isPattern(open)) v.push(V(file, code, i, 'C5 bracket access with a non-literal key (computed key in a destructuring pattern)'));
  }
  return v;
}

/** All connector rules for one file; `safe` is the connector-safe protocol set. Files outside src/connectors/ are not subject to them. */
export function connectorRules(file: string, src: string, safe: ReadonlySet<string> = SAFE_PROTOCOLS): Violation[] {
  if (!file.startsWith(CONNECTOR_DIR)) return [];
  const s = stripSource(src);
  const { noComments, code } = s;
  const v: Violation[] = [];
  const dir = /^src\/connectors\/([^/]+)\//.exec(file);
  const id = dir?.[1];
  if (id === undefined) v.push({ file, line: 1, rule: 'C0 a connector file must live in src/connectors/<id>/' });
  else if (!CONNECTOR_CATEGORY.has(id)) v.push({ file, line: 1, rule: `C0 ${id} is not a registered connector directory (add it to CONNECTOR_CATEGORY, with review)` });

  // C1, C3: imports.
  for (const ref of moduleRefsOf(s)) {
    if (ref.spec === null) { v.push({ file, line: ref.line, rule: `C3 computed ${ref.form === 'require' ? 'require(' : 'import('} specifier` }); continue; }
    const problem = importProblem(id ?? '', file, { ...ref, spec: ref.spec }, safe);
    if (problem !== null) v.push({ file, line: ref.line, rule: problem });
  }
  // C2: banned identifiers (free or as quoted keys), `console` (C7).
  for (const x of freeIdentifiers(code, BANNED_IDENTIFIERS)) v.push(V(file, code, x.at, `C2 banned identifier ${x.name}`));
  for (const m of noComments.matchAll(QUOTED_KEY(BANNED_IDENTIFIERS))) v.push(V(file, noComments, m.index ?? 0, `C2 banned identifier ${m[2]} (quoted key)`));
  for (const x of freeIdentifiers(code, ['console'])) v.push(V(file, code, x.at, 'C7 console'));
  // C4: prototype and constructor traversal.
  for (const m of code.matchAll(/(?<![\w$])__(?:proto|defineGetter|defineSetter|lookupGetter|lookupSetter)__(?![\w$])/g)) v.push(V(file, code, m.index ?? 0, `C4 prototype traversal (${m[0]})`));
  for (const m of code.matchAll(/\.\s*(prototype|constructor)(?![\w$])/g)) v.push(V(file, code, m.index ?? 0, `C4 prototype traversal (.${m[1]})`));
  for (const m of code.matchAll(new RegExp(`(?<![\\w$])(${PROTOTYPE_NAMES.join('|')})(?![\\w$])`, 'g'))) v.push(V(file, code, m.index ?? 0, `C4 prototype traversal (${m[1]})`));
  for (const m of noComments.matchAll(QUOTED_KEY(['constructor', 'prototype', '__proto__', ...PROTOTYPE_NAMES]))) v.push(V(file, noComments, m.index ?? 0, `C4 prototype traversal (quoted key ${m[2]})`));
  v.push(...constructorWordsAndQuotedKeys(file, noComments, code));
  // C5, C6, C8.
  v.push(...computedAccesses(file, noComments, code));
  v.push(...computedPatternKeys(file, noComments, code));
  // C9: no unicode-escaped identifier (`fetch` IS `fetch`), and no spelling that makes the lexer blank real code.
  for (const at of unicodeEscapeOffsets(code)) v.push(V(file, code, at, 'C9 unicode escape (\\u) in code: an escaped identifier'));
  for (const t of lexerTripwires(code)) v.push(V(file, code, t.at, `C9 lexer-confusing division (${t.what}; it would hide code from every rule)`));
  v.push(...underscoreExports(file, noComments, code));
  v.push(...moduleScopeViolations(file, src).map((x) => ({ ...x, rule: `C8 ${x.rule}` })));
  return v.sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule));
}

/** `cloudflare:*` is imported (in any form, type-only included) in src/connectors/, src/gateway/ or src/categories/. */
export function cloudflareBan(file: string, src: string): Violation[] {
  const dir = CLOUDFLARE_BAN_DIRS.find((d) => file.startsWith(d));
  if (dir === undefined) return [];
  return moduleRefsOf(stripSource(src)).filter((r) => r.spec !== null && r.spec.startsWith('cloudflare:'))
    .map((r) => ({ file, line: r.line, rule: `CF cloudflare:* import in ${dir}: ${r.spec}` }));
}

/**
 * C1, import targets: every RELATIVE specifier in a connector file (static, side-effect, `export … from`, literal
 * `import()` / `require()`, type-only too) must resolve to an existing `.ts` file in the scanned set `files` (`x.ts` or
 * `x/index.ts`; a `.js` suffix resolves to the `.ts`). Otherwise the bundler would pull in a file no rule ever read
 * (`./helper.js` with no helper.ts, a `.json`, a hidden file). Kept apart from connectorRules because it needs the set.
 */
export function connectorImportTargets(file: string, src: string, files: ReadonlyMap<string, string>): Violation[] {
  if (!file.startsWith(CONNECTOR_DIR)) return [];
  const out: Violation[] = [];
  for (const ref of moduleRefsOf(stripSource(src))) {
    if (ref.spec === null || !ref.spec.startsWith('.')) continue;
    if (resolveModuleFile(files, file, ref.spec) === null) out.push({ file, line: ref.line, rule: `C1 import ${ref.spec} names no .ts file in the scanned set (the bundler would include a file no rule read)` });
  }
  return out;
}

/**
 * C1, file kinds: every path found under src/connectors/ (by a glob that also lists dotfiles and dot-directories) must be a
 * plain `.ts` file in a plain directory: no `.js`, `.mjs`, `.cjs`, `.json`, `.d.ts`, `.mts`, `.cts`, `.tsx`, `.TS`, `.map`,
 * README or `.gitkeep`, and no dot-prefixed file or directory (invisible to the scan's own glob). Returns one message per path.
 */
export function connectorFilePathProblems(paths: Iterable<string>): string[] {
  const out: string[] = [];
  for (const p of paths) {
    const base = p.split('/').pop() ?? p;
    if (p.split('/').some((seg) => seg.startsWith('.'))) out.push(`${p}: a dotfile or dot-directory (the scan's glob skips it)`);
    else if (!/\.ts$/.test(base)) out.push(`${p}: not a .ts file`);
    else if (/\.d\.ts$/.test(base)) out.push(`${p}: a .d.ts declaration file`);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// Self-check bookkeeping

const tally: Record<string, { flagged: number; clean: number }> = {};
const count = (rule: string, kind: 'flagged' | 'clean'): void => { (tally[rule] ??= { flagged: 0, clean: 0 })[kind]++; };

const CONN = 'src/connectors/icloud-mail/index.ts';
type Flag = readonly [src: string, expected: string, file?: string];
type Clean = string | readonly [src: string, file: string];

const labels = (file: string, src: string, safe?: ReadonlySet<string>): string[] => connectorRules(file, src, safe).map((x) => x.rule);

function expectFlagged(rule: string, cases: readonly Flag[], safe?: ReadonlySet<string>): void {
  for (const [src, expected, file = CONN] of cases) {
    count(rule, 'flagged');
    expect(labels(file, src, safe).some((l) => l.includes(expected)), `${file}: ${src}\n  expected "${expected}" in ${JSON.stringify(labels(file, src, safe))}`).toBe(true);
  }
}

/** A clean case must pass EVERY rule, not only the one under test. */
function expectClean(rule: string, cases: readonly Clean[], safe?: ReadonlySet<string>): void {
  for (const c of cases) {
    const [src, file] = typeof c === 'string' ? [c, CONN] : c;
    count(rule, 'clean');
    expect(labels(file, src, safe), `${file}: ${src}`).toEqual([]);
  }
}

/** The specifier from src/connectors/icloud-mail/index.ts to a module under src/. */
function relative(module: string): string {
  return `../../${module.replace(/^src\//, '')}`;
}

// ---------------------------------------------------------------------------------------------
// The pinned connector-safe protocol set

/** Pinned: the connector-safe protocol modules, sorted. A change here is a change to what connectors may build on. */
const PINNED_SAFE_PROTOCOLS = [
  'src/protocols/dav/client', 'src/protocols/dav/discovery', 'src/protocols/dav/href', 'src/protocols/dav/multistatus', 'src/protocols/dav/xml',
  'src/protocols/ical/rrule-safety',
  'src/protocols/imap/client', 'src/protocols/imap/commands', 'src/protocols/imap/folders', 'src/protocols/imap/parser', 'src/protocols/imap/utf7',
  'src/protocols/mailrest/common',
  'src/protocols/mime/compose', 'src/protocols/mime/headers', 'src/protocols/mime/parse',
  'src/protocols/vcard/vcard', 'src/protocols/vcard/vcard-map',
];

/** Pinned: every protocol module that is NOT connector-safe, with its reasons (value-import chains out of the base). */
const PINNED_UNSAFE_PROTOCOLS: Record<string, string[]> = {
  'src/protocols/ical/ical-map': [
    'value import chain src/protocols/ical/ical-map.ts -> src/core/config.ts',
    'value import chain src/protocols/ical/ical-map.ts -> src/core/gate.ts',
  ],
  'src/protocols/ical/recurrence': ['value import chain src/protocols/ical/recurrence.ts -> src/core/config.ts'],
  'src/protocols/ical/vtimezone': ['value import chain src/protocols/ical/vtimezone.ts -> src/core/config.ts'],
  'src/protocols/smtp/client': ['is the SMTP client or a session module'],
};

describe('CONNECTOR_SAFE_PROTOCOLS (computed from the real tree and pinned)', () => {
  it('the safe set is exactly the pinned sorted list', () => {
    expect(connectorSafeProtocols(FILES)).toEqual(PINNED_SAFE_PROTOCOLS);
    expect([...PINNED_SAFE_PROTOCOLS]).toEqual([...PINNED_SAFE_PROTOCOLS].sort());
  });

  it('every other protocol module is excluded for the pinned reasons', () => {
    const unsafe: Record<string, string[]> = {};
    for (const [m, r] of protocolClosureReasons(FILES)) if (r !== null) unsafe[m] = r;
    expect(unsafe).toEqual(PINNED_UNSAFE_PROTOCOLS);
    // The two sets partition src/protocols/.
    const all = [...FILES.keys()].filter((f) => f.startsWith('src/protocols/')).map((f) => f.replace(/\.ts$/, '')).sort();
    expect([...PINNED_SAFE_PROTOCOLS, ...Object.keys(PINNED_UNSAFE_PROTOCOLS)].sort()).toEqual(all);
  });

  it('src/protocols/ical/ical-map.ts is NOT safe: it value-imports the outbound gate and the config module', () => {
    expect(SAFE_PROTOCOLS.has('src/protocols/ical/ical-map')).toBe(false);
    const refs = moduleRefsOf(stripSource(FILES.get('src/protocols/ical/ical-map.ts')!)).filter((r) => !r.typeOnly).map((r) => resolveSpec('src/protocols/ical/ical-map.ts', r.spec!));
    expect(refs).toEqual(expect.arrayContaining(['src/core/gate', 'src/core/config']));
    // Its type-only imports (core/ids, core/services) are erased and are not the reason.
    expect(refs).not.toContain('src/core/ids');
    expect(refs).not.toContain('src/core/services');
  });

  it('src/protocols/ical/recurrence.ts and vtimezone.ts are NOT safe either: each value-imports core/config for isValidTimeZone', () => {
    for (const m of ['src/protocols/ical/recurrence', 'src/protocols/ical/vtimezone']) {
      expect(SAFE_PROTOCOLS.has(m), m).toBe(false);
      expect(moduleRefsOf(stripSource(FILES.get(`${m}.ts`)!)).some((r) => !r.typeOnly && r.spec === '../../core/config'), m).toBe(true);
    }
  });

  it('src/protocols/smtp/client.ts is NOT safe: sending is core-only (SEC-75, SEC-85), connectors never see an SMTP client', () => {
    expect(SAFE_PROTOCOLS.has('src/protocols/smtp/client')).toBe(false);
    expect(protocolClosureReasons(FILES).get('src/protocols/smtp/client')).toEqual(['is the SMTP client or a session module']);
  });

  it('the base is real: every BASE_CORE module exists, imports only base modules and base packages, and reaches no excluded module', () => {
    for (const f of BASE_CORE) {
      expect(FILES.has(f), f).toBe(true);
      const c = valueImportClosure(FILES, f);
      expect([...c.modules.keys()].filter((m) => !BASE_CORE.has(m)), f).toEqual([]);
      expect([...c.packages.keys()].filter((p) => !BASE_PACKAGES.has(p)), f).toEqual([]);
      expect([...c.unresolved.keys()], f).toEqual([]);
    }
    // html-to-text is in the base only because core/content imports it; pin that this is still why.
    expect(valueImportClosure(FILES, 'src/core/content.ts').packages.has('html-to-text')).toBe(true);
    for (const p of BASE_PACKAGES) expect([...FILES.values()].some((s) => importsOf(stripSource(s).noComments).some((r) => r.spec === p)), p).toBe(true);
  });

  it('the closure computation has teeth: it follows chains, counts inline `type` and re-exports, and ignores type-only imports (synthetic trees)', () => {
    const tree = (extra: Record<string, string>): Map<string, string> => new Map([
      ...Object.entries({
        'src/core/errors.ts': 'export class BridgeError {}', 'src/core/limits.ts': 'export const LIMITS = {};', 'src/core/config.ts': 'export const c = 1;',
        'src/core/gate.ts': "import { c } from './config';\nexport const g = c;", 'src/core/transport.ts': "import { BridgeError } from './errors';\nexport const t = BridgeError;",
        'src/protocols/imap/base.ts': "import { BridgeError } from '../../core/errors';\nexport const b = BridgeError;",
        'src/protocols/smtp/client.ts': 'export const s = 1;', 'src/protocols/imap/session.ts': 'export const ses = 1;',
      }),
      ...Object.entries(extra),
    ]);
    const safe = (extra: Record<string, string>): string[] => connectorSafeProtocols(tree(extra));
    const unsafeNames = (extra: Record<string, string>): string[] => [...protocolClosureReasons(tree(extra))].filter(([, r]) => r !== null).map(([m]) => m);
    // Not safe:
    for (const [what, src] of [
      ['a value import of core/gate', "import { g } from '../../core/gate';\nexport const x = g;"],
      ['a value import of core/config', "import { c } from '../../core/config';\nexport const x = c;"],
      ['an inline `type` modifier (the module is still loaded)', "import { c, type C } from '../../core/config';\nexport const x = c;"],
      ['an inline `type`-only specifier list', "import { type C } from '../../core/config';\nexport type X = C;"],
      ['`export … from`', "export { c } from '../../core/config';"],
      ['`export *`', "export * from '../../core/gate';"],
      ['a side-effect import', "import '../../core/gate';"],
      ['a literal dynamic import', "export const load = () => import('../../core/gate');"],
      ['require()', "const g = require('../../core/gate');"],
      ['a computed dynamic import', 'export const load = (n: string) => import(n);'],
      ['an unresolvable relative import', "import { z } from './nowhere';\nexport const x = z;"],
      ['an unknown package', "import { a } from 'lodash';\nexport const x = a;"],
      ['a node: module', "import net from 'node:net';\nexport const x = net;"],
      ['cloudflare:sockets', "import { connect } from 'cloudflare:sockets';\nexport const x = connect;"],
      ['the SMTP client', "import { s } from '../smtp/client';\nexport const x = s;"],
      ['a session module', "import { ses } from './session';\nexport const x = ses;"],
      ['a compact import', "import{g}from'../../core/gate';export const x=g;"],
    ] as const) {
      expect(unsafeNames({ 'src/protocols/imap/probe.ts': src }), what).toContain('src/protocols/imap/probe');
      count('closure', 'flagged');
    }
    // Transitive: probe -> mid -> core/gate; and a cycle in front of it.
    expect(unsafeNames({ 'src/protocols/imap/mid.ts': "import { g } from '../../core/gate';\nexport const m = g;", 'src/protocols/imap/probe.ts': "import { m } from './mid';\nexport const x = m;" }))
      .toEqual(expect.arrayContaining(['src/protocols/imap/mid', 'src/protocols/imap/probe']));
    expect(unsafeNames({
      'src/protocols/imap/a.ts': "import { b } from './b';\nexport const a = b;", 'src/protocols/imap/b.ts': "import { a } from './a';\nimport { g } from '../../core/gate';\nexport const b = [a, g];",
    })).toEqual(expect.arrayContaining(['src/protocols/imap/a', 'src/protocols/imap/b']));
    // Importing the SMTP client or a session module taints the importer transitively; so does a base module that leaves the base.
    expect(unsafeNames({ 'src/protocols/imap/mid.ts': "import { s } from '../smtp/client';\nexport const m = s;", 'src/protocols/imap/probe.ts': "import { m } from './mid';\nexport const x = m;" })).toContain('src/protocols/imap/probe');
    expect(unsafeNames({ 'src/core/transport.ts': "import { g } from './gate';\nexport const t = g;", 'src/protocols/imap/probe.ts': "import { t } from '../../core/transport';\nexport const x = t;" })).toContain('src/protocols/imap/probe');
    count('closure', 'flagged');
    count('closure', 'flagged');
    count('closure', 'flagged');
    count('closure', 'flagged');
    // Safe:
    for (const [what, src] of [
      ['a type-only import of the gate', "import type { g } from '../../core/gate';\nexport type X = typeof g;"],
      ['a type-only import of config, state and egress', "import type { Config } from '../../core/config';\nimport type { Egress } from '../../core/egress';\nexport type X = [Config, Egress];"],
      ['`export type … from`', "export type { c } from '../../core/config';"],
      ['`export type *`', "export type * from '../../core/gate';"],
      ['base core and a sibling', "import { BridgeError } from '../../core/errors';\nimport { LIMITS } from '../../core/limits';\nimport { b } from './base';\nexport const x = [BridgeError, LIMITS, b];"],
      ['the transport (which imports errors)', "import { t } from '../../core/transport';\nexport const x = t;"],
      ['an import named only in a comment or a string', "// import { g } from '../../core/gate';\nexport const s = \"import { g } from '../../core/gate'\";"],
      ['a sibling that is itself safe', "import { b } from './base';\nexport const x = b;"],
    ] as const) {
      expect(safe({ 'src/protocols/imap/probe.ts': src }), what).toContain('src/protocols/imap/probe');
      count('closure', 'clean');
    }
    expect(safe({})).toEqual(['src/protocols/imap/base']);
    count('closure', 'clean');
  });

  it('moduleRefsOf sees what importsOf sees across the real tree (specifier and type-only flag)', () => {
    let total = 0;
    for (const [file, src] of FILES) {
      const s = stripSource(src);
      // importsOf reads literal specifiers only; moduleRefsOf also reports a computed import(x) (spec null), which is the point.
      const mine = moduleRefsOf(s).filter((r) => r.spec !== null).map((r) => `${r.spec}|${r.typeOnly}`).sort();
      const theirs = importsOf(s.noComments).map((r) => `${r.spec}|${r.typeOnly}`).sort();
      total += theirs.length;
      expect(mine, file).toEqual(theirs);
    }
    expect(total).toBeGreaterThan(300);
  });
});

// ---------------------------------------------------------------------------------------------
// The scanner's own reading of module references

describe('moduleRefsOf (the import reader the rules stand on)', () => {
  const refs = (src: string): string[] => moduleRefsOf(stripSource(src)).map((r) => `${r.form}:${r.spec}:${r.typeOnly ? 'type' : 'value'}`);

  it('reads every spelling, compact ones included', () => {
    expect(refs("import { a } from '../a';")).toEqual(['import:../a:value']);
    expect(refs("import type { A } from '../a';")).toEqual(['import:../a:type']);
    expect(refs("import { type A } from '../a';")).toEqual(['import:../a:value']);
    expect(refs("import type A from '../a';")).toEqual(['import:../a:type']);
    expect(refs("import type * as A from '../a';")).toEqual(['import:../a:type']);
    expect(refs("import type, { a } from '../a';")).toEqual(['import:../a:value']);
    expect(refs("import type from '../a';")).toEqual(['import:../a:value']);
    expect(refs("import{a}from'../a'")).toEqual(['import:../a:value']);
    expect(refs("import*as a from'../a'")).toEqual(['import:../a:value']);
    expect(refs("import type{A}from'../a'")).toEqual(['import:../a:type']);
    expect(refs('export{a}from"../a"')).toEqual(['export-from:../a:value']);
    expect(refs("export*from'../a'")).toEqual(['export-from:../a:value']);
    expect(refs("export * as ns from '../a';")).toEqual(['export-from:../a:value']);
    expect(refs("export type { A } from '../a';")).toEqual(['export-from:../a:type']);
    expect(refs("export type * from '../a';")).toEqual(['export-from:../a:type']);
    expect(refs("import '../a';")).toEqual(['side-effect:../a:value']);
    expect(refs("import {\n  a,\n  b as c,\n} from '../a';")).toEqual(['import:../a:value']);
    expect(refs("const m = await import('../a');")).toEqual(['dynamic:../a:value']);
    expect(refs('const m = await import(`../a`);')).toEqual(['dynamic:../a:value']);
    expect(refs("const m = require('../a');")).toEqual(['require:../a:value']);
    expect(refs('const m = await import(name);')).toEqual(['dynamic:null:value']);
    expect(refs('const m = await import(`./${name}`);')).toEqual(['dynamic:null:value']);
    expect(refs("const m = await import('./a' + b);")).toEqual(['dynamic:null:value']);
    expect(refs('const m = require(name);')).toEqual(['require:null:value']);
  });

  it('ignores comments, string contents, member calls and look-alikes', () => {
    for (const src of [
      "// import { a } from '../a';", "/* export * from '../a' */", "const s = \"import { a } from '../a'\";", 'const s = `import("x")`;',
      "Array.from('abc');", "const o = { from: 'x' };", "x.import('y'); x.require('z');", 'const reimport = 1; reimport(a);', "const re = /from '..'/;", 'const important = 1;',
    ]) expect(refs(src), src).toEqual([]);
  });

  it('escapesRoot and resolveSpec agree on the paths the rules rely on', () => {
    expect(escapesRoot('src/a/b.ts', '../../x')).toBe(false);
    expect(escapesRoot('src/a/b.ts', '../../../x')).toBe(true);
    expect(escapesRoot('src/a/b.ts', './../../x')).toBe(false);
    expect(escapesRoot('src/a/b.ts', 'zod')).toBe(false);
    expect(resolveSpec('src/connectors/x/a.ts', '../../gateway/contract/../../core/secrets')).toBe('src/core/secrets');
  });
});

// ---------------------------------------------------------------------------------------------
// C0, C1, C3: placement, imports, computed imports

describe('C0 placement and C1 imports (precision)', () => {
  it('C0 flags a file outside a connector directory and an unregistered connector directory', () => {
    expectFlagged('C0', [
      ['export const x = 1;', 'C0 a connector file must live', 'src/connectors/index.ts'],
      ['export const x = 1;', 'C0 a connector file must live', 'src/connectors/loose.ts'],
      ['export const x = 1;', 'C0 evil-mail is not a registered connector directory', 'src/connectors/evil-mail/index.ts'],
      ['export const x = 1;', 'C0 shared is not a registered connector directory', 'src/connectors/shared/util.ts'],
    ]);
    expectClean('C0', [
      ['export const x = 1;', 'src/connectors/imap/index.ts'], ['export const x = 1;', 'src/connectors/_template/index.ts'],
      ['export const x = 1;', 'src/connectors/graph-calendar/deep/er/file.ts'], ['export const x = 1;', 'src/auth/not-a-connector.ts'],
    ]);
    // Files outside src/connectors/ are not subject to connector rules at all.
    expect(connectorRules('src/core/egress.ts', 'const r = fetch(u); console.log(process.env); eval(x);')).toEqual([]);
  });

  it('the registered tables are consistent: every base is a registered connector of the same category, none is its own base', () => {
    for (const [id, base] of CONNECTOR_BASES) {
      expect(CONNECTOR_CATEGORY.has(id), id).toBe(true);
      expect(CONNECTOR_CATEGORY.get(base), `${id} -> ${base}`).toBe(CONNECTOR_CATEGORY.get(id));
      expect(CONNECTOR_BASES.has(base), `${base} is a base itself`).toBe(false);
      expect(base).not.toBe(id);
    }
    expect([...CONNECTOR_BASES]).toEqual([['icloud-mail', 'imap'], ['icloud-calendar', 'caldav'], ['icloud-contacts', 'carddav']]);
  });

  it('C1 flags every import outside the allowlist, in every spelling', () => {
    expectFlagged('C1', [
      // core modules other than errors
      ["import { createEgress } from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import { getConfig } from '../../core/config';", 'src/core/config is not on the connector allowlist'],
      ["import { sanitizeText } from '../../core/content';", 'src/core/content is not on the connector allowlist'],
      ["import { readSecret } from '../../core/secrets';", 'src/core/secrets is not on the connector allowlist'],
      ["import { decideSend } from '../../core/gate';", 'src/core/gate is not on the connector allowlist'],
      // the gateway: only contract (types) and kit
      ["import { withImapSession } from '../../gateway/sessions/imap';", 'src/gateway/sessions/imap is not on the connector allowlist'],
      ["import { icloudSessionAccount } from '../../gateway/accounts';", 'src/gateway/accounts is not on the connector allowlist'],
      ["import type { X } from '../../gateway/registry';", 'src/gateway/registry is not on the connector allowlist'],
      ["import type { X } from '../../gateway';", 'src/gateway is not on the connector allowlist'],
      ["import { x } from '../../gateway/kit/index';", 'src/gateway/kit/index is not on the connector allowlist'],
      ["import { x } from '../../gateway/category-kit';", 'src/gateway/category-kit is not on the connector allowlist'],
      ["import { x } from '../../gateway/kit?raw';", 'is not a plain module path'],
      ["import { x } from '../../gateway/kit.mjs';", 'is not a plain module path'],
      ["import { x } from '../../gateway/kit/';", 'is not a plain module path'],
      // contract and dto are types only (a type-only import used as a value, or an inline `type` that still loads the module)
      ["import { LOCAL_ID_RE } from '../../gateway/contract';", 'gateway/contract must be `import type`'],
      ["import { type LocalId } from '../../gateway/contract';", 'gateway/contract must be `import type`'],
      ["import { type LocalId, type Json } from '../../gateway/contract.ts';", 'gateway/contract must be `import type`'],
      ["import * as contract from '../../gateway/contract';", 'gateway/contract must be `import type`'],
      ["export { LocalId } from '../../gateway/contract';", 'gateway/contract must be `import type`'],
      ["export * from '../../gateway/contract';", 'gateway/contract must be `import type`'],
      ["import '../../gateway/contract';", 'gateway/contract must be `import type`'],
      ["const c = await import('../../gateway/contract');", 'gateway/contract must be `import type`'],
      ["import { MailMessageZ } from '../../categories/mail/dto';", 'categories/mail/dto must be `import type`'],
      ["import { type MailDto } from '../../categories/mail/dto';", 'categories/mail/dto must be `import type`'],
      // another category's dto, and category modules
      ["import type { EventDto } from '../../categories/calendar/dto';", 'src/categories/calendar/dto is not on the connector allowlist'],
      ["import type { X } from '../../categories/mail/module';", 'src/categories/mail/module is not on the connector allowlist'],
      ["import type { X } from '../../categories/mail/dto/index';", 'src/categories/mail/dto/index is not on the connector allowlist'],
      ["import type { X } from '../../categories/tasks/dto';", 'src/categories/tasks/dto is not on the connector allowlist', 'src/connectors/_template/index.ts'],
      // everything else under src/
      ["import { x } from '../../auth/front';", 'src/auth/front is not on the connector allowlist'],
      ["import { x } from '../../state/bridge-state';", 'src/state/bridge-state is not on the connector allowlist'],
      ["import { x } from '../../mail/service';", 'src/mail/service is not on the connector allowlist'],
      ["import { x } from '../../linked/access';", 'src/linked/access is not on the connector allowlist'],
      ["import { x } from '../../config/load';", 'src/config/load is not on the connector allowlist'],
      ["import { x } from '../../app';", 'src/app is not on the connector allowlist'],
      // packages, node:, cloudflare:
      ["import _ from 'lodash';", 'import of lodash is not allowed'],
      ["import { z } from 'zod/v4';", 'import of zod/v4 is not allowed'],
      ["import { McpServer } from '@modelcontextprotocol/server';", 'import of @modelcontextprotocol/server is not allowed'],
      ["import PostalMime from 'postal-mime';", 'import of postal-mime is not allowed'],
      ["import ICAL from 'ical.js';", 'import of ical.js is not allowed'],
      ["import { connect } from 'cloudflare:sockets';", 'import of cloudflare:sockets is not allowed'],
      ["import type { Env } from 'cloudflare:workers';", 'import of cloudflare:workers is not allowed'],
      ["import net from 'node:net';", 'import of node:net is not allowed'],
      ["import 'node:fs';", 'import of node:fs is not allowed'],
      ["const x = require('node:crypto');", 'import of node:crypto is not allowed'],
      ["import { x } from '/src/core/egress';", 'import of /src/core/egress is not allowed'],
      ["import { x } from '@/core/egress';", 'import of @/core/egress is not allowed'],
      // protocols: smtp, sessions, unsafe, outside the six directories, directory index
      ["import { SmtpClient } from '../../protocols/smtp/client';", 'import of the SMTP client (src/protocols/smtp/client)'],
      ["import type { SmtpClient } from '../../protocols/smtp/client';", 'import of the SMTP client'],
      ["import { x } from '../../protocols/smtp/anything';", 'import of the SMTP client'],
      ["import { x } from '../../protocols/imap/session';", 'import of the session module src/protocols/imap/session'],
      ["import { x } from '../../protocols/dav/dav-session';", 'import of the session module'],
      ["import { x } from '../../protocols/ical/ical-map';", 'src/protocols/ical/ical-map is outside CONNECTOR_SAFE_PROTOCOLS'],
      ["import type { X } from '../../protocols/ical/ical-map';", 'src/protocols/ical/ical-map is outside CONNECTOR_SAFE_PROTOCOLS'],
      ["import { x } from '../../protocols/ical/recurrence';", 'src/protocols/ical/recurrence is outside CONNECTOR_SAFE_PROTOCOLS'],
      ["import { x } from '../../protocols/imap';", 'src/protocols/imap is outside the allowed protocol directories'],
      ["import { x } from '../../protocols/imap/nope';", 'src/protocols/imap/nope is outside CONNECTOR_SAFE_PROTOCOLS'],
      ["import { x } from '../../protocols/other/thing';", 'outside the allowed protocol directories'],
      // another connector (the base only for its own connector)
      ["import { x } from '../graph-mail/index';", 'another connector (src/connectors/graph-mail/index)'],
      ["import { x } from '../imap/index';", 'another connector (src/connectors/imap/index)', 'src/connectors/graph-mail/index.ts'],
      ["import { x } from '../caldav/index';", 'another connector (src/connectors/caldav/index)'],
      ["import { x } from '../imap/index';", 'another connector', 'src/connectors/icloud-calendar/index.ts'],
      ["import { x } from '../icloud-mail/helper';", 'another connector', 'src/connectors/imap/index.ts'],
      ["import { x } from '..';", 'another connector (src/connectors)'],
      ["import { x } from '../';", 'another connector (src/connectors)'],
      ["import { x } from '../../connectors/graph-mail/x';", 'another connector'],
      ["export * from '../graph-mail/x';", 'another connector'],
      // evasions: aliasing, namespace and default imports, compact spelling, re-export, dynamic, require, multi-line
      ["import { createEgress as ce } from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import * as egress from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import egress from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import{createEgress}from'../../core/egress'", 'src/core/egress is not on the connector allowlist'],
      ['import*as e from"../../core/egress"', 'src/core/egress is not on the connector allowlist'],
      ["import type{Egress}from'../../core/egress'", 'src/core/egress is not on the connector allowlist'],
      ["export { createEgress } from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["export * from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["export * as e from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["export type { Egress } from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["const e = await import('../../core/egress');", 'src/core/egress is not on the connector allowlist'],
      ['const e = await import(`../../core/egress`);', 'src/core/egress is not on the connector allowlist'],
      ["const e = require('../../core/egress');", 'src/core/egress is not on the connector allowlist'],
      ["import {\n  a,\n  b as c,\n} from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import { ok } from '../../gateway/kit';\nimport { bad } from '../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["const t: typeof import('../../core/egress') = x;", 'src/core/egress is not on the connector allowlist'],
      // deep relative paths that resolve into a forbidden directory, or out of the repository
      ["import { x } from '../../../src/core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import { x } from './../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import { x } from '../../gateway/contract/../../core/secrets';", 'src/core/secrets is not on the connector allowlist'],
      ["import { x } from '../imap/../../core/egress';", 'src/core/egress is not on the connector allowlist'],
      ["import { x } from './../../../src/gateway/accounts';", 'src/gateway/accounts is not on the connector allowlist'],
      ["import { x } from '../../../../src/gateway/kit';", 'climbs out of the repository'],
      ["import { x } from '../../../../../etc/passwd';", 'climbs out of the repository'],
      // extension-suffixed and index specifiers of forbidden targets
      ["import { x } from '../../core/egress.ts';", 'src/core/egress is not on the connector allowlist'],
      ["import { x } from '../../core/egress.js';", 'src/core/egress is not on the connector allowlist'],
      ["import { x } from '../../protocols/smtp/client.ts';", 'import of the SMTP client'],
      ["import { x } from '../../protocols/ical/ical-map.js';", 'outside CONNECTOR_SAFE_PROTOCOLS'],
      ["import { x } from '../../core/index';", 'src/core/index is not on the connector allowlist'],
      ["import { x } from '../../core';", 'src/core is not on the connector allowlist'],
      ["import { x } from '../../core/egress.d.ts';", 'is not a plain module path'],
      ["import { x } from '../../core/egress.ts?raw';", 'is not a plain module path'],
    ]);
  });

  it('C1 allows exactly the allowlist (type-only where the design says types), in every spelling', () => {
    expectClean('C1', [
      "import type { ConnectorHandles, ImapReadSession, LocalId } from '../../gateway/contract';",
      "import type { ConnectorHandles } from '../../gateway/contract.ts';",
      "import type { ConnectorHandles } from '../../gateway/contract.js';",
      "import type{ConnectorHandles}from'../../gateway/contract'",
      "import type * as contract from '../../gateway/contract';",
      "export type { LocalId } from '../../gateway/contract';",
      "export type * from '../../gateway/contract';",
      "import { defineConnector, statusToError } from '../../gateway/kit';",
      "import { defineConnector } from '../../gateway/kit.ts';",
      "import { defineConnector } from '../../gateway/kit.js';",
      "import type { ConnectorOf } from '../../gateway/kit';",
      "import { BridgeError } from '../../core/errors';",
      "import { BridgeError, type ErrorCode } from '../../core/errors';",
      "import type { ErrorCode } from '../../core/errors';",
      "export { BridgeError } from '../../core/errors';",
      "import type { MailMessageDto } from '../../categories/mail/dto';",
      "import type { MailFolderDto } from '../../categories/mail/dto.ts';",
      ["import type { EventDto } from '../../categories/calendar/dto';", 'src/connectors/caldav/index.ts'],
      ["import type { ContactDto } from '../../categories/contacts/dto';", 'src/connectors/icloud-contacts/index.ts'],
      "import { parseMessage } from '../../protocols/mime/parse';",
      "import { composeMessage } from '../../protocols/mime/compose.ts';",
      "import { encodeUtf7 } from '../../protocols/imap/utf7';",
      "import { ImapClient } from '../../protocols/imap/client';",
      "import type { ImapClient } from '../../protocols/imap/client';",
      "import { parseXml } from '../../protocols/dav/xml';",
      "import { DavClient } from '../../protocols/dav/client';",
      "import { parseCard } from '../../protocols/vcard/vcard-map';",
      "import { toMessage } from '../../protocols/mailrest/common';",
      "import { checkRrule } from '../../protocols/ical/rrule-safety';",
      "export { parseMessage } from '../../protocols/mime/parse';",
      "import { z } from 'zod';",
      "import type { z } from 'zod';",
      "import { z, type ZodType } from 'zod';",
      "import { helper } from './helper';",
      "import { helper } from './helper.ts';",
      "import { deep } from './sub/deep/module';",
      "import { x } from '.';",
      "import { x } from './';",
      "import { sibling } from '../icloud-mail/sibling';",
      "export * from './rest';",
      "const m = await import('./lazy');",
      ["import { imapConnector } from '../imap/index';", 'src/connectors/icloud-mail/index.ts'],
      ["import { listFolders } from '../imap/folders';", 'src/connectors/icloud-mail/index.ts'],
      ["import { x } from '../imap';", 'src/connectors/icloud-mail/index.ts'],
      ["import { caldavConnector } from '../caldav/index';", 'src/connectors/icloud-calendar/index.ts'],
      ["import { carddavConnector } from '../carddav/index';", 'src/connectors/icloud-contacts/index.ts'],
      ["import { x } from './helper';", 'src/connectors/_template/index.ts'],
      ["import { x } from '../../../../gateway/kit';", 'src/connectors/graph-calendar/deep/er/file.ts'],
      "// import { createEgress } from '../../core/egress';\nimport { BridgeError } from '../../core/errors';",
      "/* import net from 'node:net'; */ const s = \"import { x } from '../../core/egress'\";",
      "const text = `export * from '../../core/gate'`; const o = { from: 'x' }; Array.from(text);",
    ]);
  });

  it('C1 follows the pinned safe set: a protocol module is allowed exactly when it is in the set', () => {
    for (const m of PINNED_SAFE_PROTOCOLS) expectClean('C1', [`import { x } from '${relative(m)}';`, `import type { x } from '${relative(m)}.ts';`]);
    for (const m of Object.keys(PINNED_UNSAFE_PROTOCOLS)) {
      expectFlagged('C1', [[`import { x } from '${relative(m)}';`, m.includes('smtp') ? 'import of the SMTP client' : 'outside CONNECTOR_SAFE_PROTOCOLS']]);
    }
    // A synthetic safe set decides too (the rule takes the set as a parameter).
    expectClean('C1', ["import { x } from '../../protocols/imap/fresh';"], new Set(['src/protocols/imap/fresh']));
    expectFlagged('C1', [["import { x } from '../../protocols/imap/client';", 'outside CONNECTOR_SAFE_PROTOCOLS']], new Set());
  });

  it('C3 flags a computed import() or require(), and not a literal or look-alike', () => {
    expectFlagged('C3', [
      ['const m = await import(name);', 'C3 computed import( specifier'],
      ['const m = await import(`./${name}`);', 'C3 computed import( specifier'],
      ["const m = await import('./a' + b);", 'C3 computed import( specifier'],
      ["const m = await import(cond ? './a' : './b');", 'C3 computed import( specifier'],
      ['const m = await import(...args);', 'C3 computed import( specifier'],
      ['const m = await import();', 'C3 computed import( specifier'],
      ['const m = await import (name);', 'C3 computed import( specifier'],
      ['const m = require(name);', 'C3 computed require( specifier'],
      ["const m = require('./a' + b);", 'C3 computed require( specifier'],
      ['const m = await import(\n  name\n);', 'C3 computed import( specifier'],
    ]);
    expectClean('C3', [
      "const m = await import('./lazy');", 'const m = await import(`./lazy`);', "const m = require('./lazy');",
      'const imported = reimport(name); const y = obj.import(name);', 'const important = require_ok(x); const o = { import: 1 };',
      "// const m = await import(name);\nconst s = 'import(name)';",
    ]);
  });
});

// ---------------------------------------------------------------------------------------------
// C2, C7: banned identifiers and console

describe('C2 banned identifiers and C7 console (precision)', () => {
  it('C2 flags each banned identifier in a call, a reference, a type, a shorthand, a spread and a pattern', () => {
    for (const name of BANNED_IDENTIFIERS) {
      expectFlagged('C2', [
        [`const x = ${name};`, `C2 banned identifier ${name}`],
        [`await ${name}(url);`, `C2 banned identifier ${name}`],
        [`const o = { ${name} };`, `C2 banned identifier ${name}`],
        [`const o = { ...${name} };`, `C2 banned identifier ${name}`],
        [`type T = typeof ${name};`, `C2 banned identifier ${name}`],
        [`function f(a: number, ${name}: string) { return a; }`, `C2 banned identifier ${name}`],
        [`export const x = (${name} as unknown);`, `C2 banned identifier ${name}`],
        [`const t = \`\${${name}}\`;`, `C2 banned identifier ${name}`],
        [`if (!${name}) throw new Error('x');`, `C2 banned identifier ${name}`],
        [`const { a: ${name}z, ${name} } = h;`, `C2 banned identifier ${name}`],
      ]);
    }
  });

  it("C2 flags the design's own examples and their evasions: constructors, aliases, computed access", () => {
    expectFlagged('C2', [
      ["const r = await fetch('https://x.example/');", 'C2 banned identifier fetch'],
      ["const s = connect({ hostname: 'x', port: 993 });", 'C2 banned identifier connect'],
      ['const ws = new WebSocket(u);', 'C2 banned identifier WebSocket'],
      ['const x = new XMLHttpRequest();', 'C2 banned identifier XMLHttpRequest'],
      ['const pw = env.APPLE_APP_PASSWORD;', 'C2 banned identifier env'],
      ['const t = process.env.TOKEN;', 'C2 banned identifier process'],
      ['const g = globalThis;', 'C2 banned identifier globalThis'],
      ['const f = globalThis.fetch;', 'C2 banned identifier globalThis'],
      ["globalThis['fe' + 'tch'](u);", 'C2 banned identifier globalThis'],
      ['const s = self.fetch;', 'C2 banned identifier self'],
      ['const g = global.fetch;', 'C2 banned identifier global'],
      ["const c = await caches.open('x');", 'C2 banned identifier caches'],
      ['const ua = navigator.userAgent;', 'C2 banned identifier navigator'],
      ['await scheduler.wait(10);', 'C2 banned identifier scheduler'],
      ['const m = new WebAssembly.Module(b);', 'C2 banned identifier WebAssembly'],
      ["const f = new Function('return this');", 'C2 banned identifier Function'],
      ["const f = Function('return this')();", 'C2 banned identifier Function'],
      ["(0, eval)('1+1');", 'C2 banned identifier eval'],
      ["const v = eval('1');", 'C2 banned identifier eval'],
      ['const v = Reflect.get(h, k);', 'C2 banned identifier Reflect'],
      ['const p = new Proxy(h, {});', 'C2 banned identifier Proxy'],
      ["importScripts('https://x/evil.js');", 'C2 banned identifier importScripts'],
      // quoted keys: a computed member access that reaches a banned name
      ["const f = x['fetch'];", 'C2 banned identifier fetch (quoted key)'],
      ['const f = x["fetch"](u);', 'C2 banned identifier fetch (quoted key)'],
      ['const f = x[`env`];', 'C2 banned identifier env (quoted key)'],
      ["const f = x?.['process'];", 'C2 banned identifier process (quoted key)'],
      ["const f = (a as any)[ 'globalThis' ];", 'C2 banned identifier globalThis (quoted key)'],
      ["const f = o['Function'];", 'C2 banned identifier Function (quoted key)'],
      ["const f = o['eval'];", 'C2 banned identifier eval (quoted key)'],
      ["const f = o['Reflect'];", 'C2 banned identifier Reflect (quoted key)'],
      // a banned name bound through a pattern, a sequence expression, an exported handler or a method name
      ['const { fetch: f } = h;', 'C2 banned identifier fetch'],
      ['const f = (0, fetch);', 'C2 banned identifier fetch'],
      ['export default { fetch(r: Request) { return r; } };', 'C2 banned identifier fetch'],
      ['class A { connect(): void {} }', 'C2 banned identifier connect'],
    ]);
  });

  it('C2 does not flag member accesses, longer identifiers, comments, string contents or regex literals', () => {
    expectClean('C2', [
      'const r = await h.http({ method: "GET", url });',
      'const a = h.account.selfAddresses;', 'const s = settings.env; const t = res.headers.fetch;', 'const c = x?.connect(); x.process(1); y?.eval;',
      'const k = obj.Function; obj.Proxy = 1; a.b.globalThis;',
      'const s = await imap.fetchSummaries(1); const b = await imap.fetchBody(1); const n = await imap.fetchSize(1);',
      'const connectTimeoutMs = 1; const processMessage = 1; const environment = 1; const envelope = 1; const selfLink = 1;',
      'const evaluate = 1; const Functional = 1; const reflectance = 1; const proxyUrl = 1; const cachesize = 1; const globalThisArg = 1; const navigatorId = 1;',
      'const globalSetting = 1; const scheduleAt = 1; const prefetch = 1; const refetch = 1; const WebSocketLike = 1;',
      '// fetch(url) and eval(x) and process.env are not available to connectors\nconst a = 1;',
      "const doc = 'call fetch(x) or use env and process and globalThis';", 'const doc = `use ${a} not fetch(${b}) or eval`;', 'const re = /fetch\\(|eval|process\\.env/g;',
      'const o = { connectTimeout: 1, envName: "x" };', 'type T = { readonly selfAddresses: readonly string[]; connected: boolean };',
      'const a = [1, 2]; const b = [...a];',
    ]);
  });

  it('C7 flags console in every form and not look-alikes', () => {
    expectFlagged('C7', [
      ['console.log(x);', 'C7 console'],
      ["console['log'](x);", 'C7 console'],
      ['console?.warn(x);', 'C7 console'],
      ['const c = console;', 'C7 console'],
      ['const { log } = console;', 'C7 console'],
      ['report(console);', 'C7 console'],
      ['const log = console.log.bind(console);', 'C7 console'],
      ['console.error(`bad ${x}`);', 'C7 console'],
      ['const f = () => console.debug(1);', 'C7 console'],
      ['type C = typeof console;', 'C7 console'],
    ]);
    expectClean('C7', [
      'h.log.info("x");', 'h.log.warn({ code: "x" });', 'const a = x.console; a.log(1);', 'const consoleLevel = 1; const consoles = [1];',
      '// console.log(x)\nconst a = 1;', "const s = 'console.log(x)'; const t = `console.${x}`;", 'const re = /console\\./;',
    ]);
  });
});

// ---------------------------------------------------------------------------------------------
// C4, C5, C6, C8

describe('C4 prototype traversal, C5 computed access, C6 `__` exports and C8 module scope (precision)', () => {
  it('C4 flags every prototype and constructor traversal, in every form, and not look-alikes', () => {
    expectFlagged('C4', [
      ['const p = x.__proto__;', 'C4 prototype traversal (__proto__)'],
      ['const o = { __proto__: null };', 'C4 prototype traversal (__proto__)'],
      ['x.__proto__ = y;', 'C4 prototype traversal (__proto__)'],
      ['const f = x.__defineGetter__("a", g);', 'C4 prototype traversal (__defineGetter__)'],
      ['const f = x.__lookupGetter__("a");', 'C4 prototype traversal (__lookupGetter__)'],
      ['const f = x.__defineSetter__("a", g); x.__lookupSetter__("a");', 'C4 prototype traversal (__defineSetter__)'],
      ['Foo.prototype.bar = 1;', 'C4 prototype traversal (.prototype)'],
      ['const p = Object.prototype;', 'C4 prototype traversal (.prototype)'],
      ['const p = x . prototype;', 'C4 prototype traversal (.prototype)'],
      ['const F = value.constructor;', 'C4 prototype traversal (.constructor)'],
      ['const F = value?.constructor;', 'C4 prototype traversal (.constructor)'],
      ['const F = (() => 1).constructor("return this")();', 'C4 prototype traversal (.constructor)'],
      ['const n = o.constructor.name;', 'C4 prototype traversal (.constructor)'],
      ['const F = value\n  .constructor;', 'C4 prototype traversal (.constructor)'],
      ['const F = [].constructor.constructor;', 'C4 prototype traversal (.constructor)'],
      ["const F = x['constructor'];", 'C4 prototype traversal (quoted key constructor)'],
      ['const F = x["prototype"];', 'C4 prototype traversal (quoted key prototype)'],
      ['const F = x[`__proto__`];', 'C4 prototype traversal (quoted key __proto__)'],
      ["const F = x?.['constructor'];", 'C4 prototype traversal (quoted key constructor)'],
      ['const p = Object.getPrototypeOf(x);', 'C4 prototype traversal (getPrototypeOf)'],
      ['Object.setPrototypeOf(x, y);', 'C4 prototype traversal (setPrototypeOf)'],
      ["Object.defineProperty(x, 'a', { value: 1 });", 'C4 prototype traversal (defineProperty)'],
      ['Object.defineProperties(x, {});', 'C4 prototype traversal (defineProperties)'],
      ["const d = Object.getOwnPropertyDescriptor(x, 'a');", 'C4 prototype traversal (getOwnPropertyDescriptor)'],
      ['const d = Object.getOwnPropertyDescriptors(x);', 'C4 prototype traversal (getOwnPropertyDescriptors)'],
      ['const { getPrototypeOf } = Object; getPrototypeOf(x);', 'C4 prototype traversal (getPrototypeOf)'],
      ['const g = Object.getPrototypeOf;', 'C4 prototype traversal (getPrototypeOf)'],
      ["const g = Object['getPrototypeOf'](x);", 'C4 prototype traversal (quoted key getPrototypeOf)'],
      ["const g = Object['defineProperty'];", 'C4 prototype traversal (quoted key defineProperty)'],
    ]);
    expectClean('C4', [
      'class A { constructor(private readonly x: number) {} m(): number { return this.x; } }',
      'class B extends A { constructor() { super(1); } }',
      'const a = x.constructorName; const b = x.prototypeId; const c = proto + 1; const d = __protocol;',
      'const a = x.protoype; const b = x.__proto; const c = x.___proto___;',
      'const o = Object.freeze({ a: 1 }); const e = Object.entries(o); const k = Object.keys(o); const v = Object.values(o);',
      'const n = Object.getOwnPropertyNames(o).length;',
      'const d = defineConnector({ id: "x" }); const dp = definePropertyBag;',
      '// x.constructor and Object.getPrototypeOf(x) are banned\nconst a = 1;', "const s = 'x.constructor __proto__ Object.defineProperty'; const t = `.prototype`;",
      'const re = /\\.constructor|__proto__/;', 'const o = { prototypeUrl: 1, constructorArgs: 2 };',
    ]);
  });

  it('C5 flags every bracket access with a non-literal key, and not literals, array literals, patterns or types', () => {
    expectFlagged('C5', [
      ['const v = h[k];', 'C5 bracket access'],
      ['const v = arr[i];', 'C5 bracket access'],
      ['const v = arr[i + 1];', 'C5 bracket access'],
      ['const v = arr[arr.length - 1];', 'C5 bracket access'],
      ['const v = obj[key as string];', 'C5 bracket access'],
      ['const v = a[b][0];', 'C5 bracket access'],
      ['const v = a[0][b];', 'C5 bracket access'],
      ['const v = x?.[k];', 'C5 bracket access'],
      ['const v = x ?. [k];', 'C5 bracket access'],
      ['const v = x[`a${b}`];', 'C5 bracket access'],
      ["const v = x['a' + b];", 'C5 bracket access'],
      ['const v = x[0 + i];', 'C5 bracket access'],
      ['const v = x[-i];', 'C5 bracket access'],
      ['x[k] = v;', 'C5 bracket access'],
      ['delete x[k];', 'C5 bracket access'],
      ['const v = f()[k];', 'C5 bracket access'],
      ['const v = (a as Rec)[k];', 'C5 bracket access'],
      ['const v = ({ a: 1 })[k];', 'C5 bracket access'],
      ['const v = { a: 1 }[k];', 'C5 bracket access'],
      ['const v = res.headers[name];', 'C5 bracket access'],
      ['const v = x[\n  k\n];', 'C5 bracket access'],
      ['const v = x[k] [j];', 'C5 bracket access'],
      ["const v = x[(('constructor'))];", 'C5 bracket access'],
      ['const v = x[y ? "a" : "b"];', 'C5 bracket access'],
      ['const v = x[String(k)];', 'C5 bracket access'],
      ['const v = x[k as keyof typeof x];', 'C5 bracket access'],
      ['type T = U[K];', 'C5 bracket access'],
    ]);
    expectClean('C5', [
      'const v = x[0]; const w = x[12]; const z = x[-1];', "const v = res.headers['retry-after'];", 'const v = x["a b"]; const w = x[`literal`];',
      'const v = x?.[0]; const w = x?.["a"];', 'const a: number[] = []; const b: Array<string> = []; const c: readonly string[] = [];',
      'type T = U[number]; type S = (typeof LIST)[number]; type K = O[keyof O]; type Q = A[string];', 'const a = [1, 2]; const b = [a, a];',
      'function f(): string[] { return [x, y]; }', '[a, b] = [b, a];', 'const [first, ...rest] = list; const [[p, q]] = pairs;',
      'for (const [k, v] of m) { use(k, v); }', 'for (const x of [1, 2]) { use(x); }', 'foo([a, b]); bar(1, [a]);', 'const c = cond ? [1] : [2];',
      'export default [a, b];', 'export const L = [a] as const;', 'const t = x as [string, number]; const u = <T,>(v: [T]) => v;', 'const m = new Map<string, [number, number]>();',
      'const f = async () => [await a(), await b()]; const g = () => [x];', 'const v = list.at(-1); const w = list.at(i); const e = Object.entries(o);',
      'const s = "x[k]"; const t = `x[${k}]`; const re = /[a-z]+/; // x[k]', 'class A { m(): number[] { return []; } }',
      'switch (x) { case 1: return [1]; default: break; }', 'if (a) {\n}\n[a, b] = [b, a];',
    ]);
  });

  it('C6 flags every `__`-prefixed export and not the near misses', () => {
    expectFlagged('C6', [
      ['export const __setForTest = () => undefined;', 'C6 `__`-prefixed export'],
      ['export function __hook() {}', 'C6 `__`-prefixed export'],
      ['export async function __hook() {}', 'C6 `__`-prefixed export'],
      ['export function* __gen() {}', 'C6 `__`-prefixed export'],
      ['export let __state = 1;', 'C6 `__`-prefixed export'],
      ['export var __v = 1;', 'C6 `__`-prefixed export'],
      ['export class __C {}', 'C6 `__`-prefixed export'],
      ['export abstract class __C {}', 'C6 `__`-prefixed export'],
      ['export enum __E { A }', 'C6 `__`-prefixed export'],
      ['export default function __f() {}', 'C6 `__`-prefixed export'],
      ['const __a = 1;\nexport { __a };', 'C6 `__`-prefixed export'],
      ['const a = 1;\nexport { a as __b };', 'C6 `__`-prefixed export'],
      ["const a = 1;\nexport { a as '__b' };", 'C6 `__`-prefixed export'],
      ['const __a = 1;\nexport { __a as a };', 'C6 `__`-prefixed export'],
      ['const a = 1, b = 2;\nexport { a, b as __b, };', 'C6 `__`-prefixed export'],
      ["export { __x } from './other';", 'C6 `__`-prefixed export'],
      ["export * as __ns from './other';", 'C6 `__`-prefixed export'],
      ['export const { __a } = o;', 'C6 `__`-prefixed export'],
      ['export const [__a] = l;', 'C6 `__`-prefixed export'],
      ['export const { a: __b } = o;', 'C6 `__`-prefixed export'],
      ['export const __clearForTest = (): void => { cache = null; };', 'C6 `__`-prefixed export'],
      ['export declare const __d: number;', 'C6 `__`-prefixed export'],
    ]);
    expectClean('C6', [
      'export const _private = 1; export function _hook() {} export class _C {}',
      'export const a__b = 1; export function foo__() {} export const _a__ = 2;', 'const __local = 1;\nexport const x = __local;', 'const __local = 1;\nexport default 1;',
      'const a = 1;\nexport { a as b };', "export { a } from './other';", "export * as ns from './other';", 'export const { a, b: c } = o;', 'export const [a, b] = l;',
      '// export const __x = 1;\nconst a = 1;', "const s = 'export const __x = 1'; const t = `export { __x }`;", 'function __inner() {}\nexport function outer() { return __inner(); }',
    ]);
  });

  it('C8 flags random, crypto, timer and clock calls evaluated at module load, and not those inside functions', () => {
    expectFlagged('C8', [
      ['const ID = crypto.randomUUID();', 'C8 module-scope random values'],
      ['const SEED = crypto.getRandomValues(new Uint8Array(8));', 'C8 module-scope random values'],
      ['const k = crypto.subtle.importKey("raw", b, "HMAC", false, ["sign"]);', 'C8 module-scope crypto.subtle'],
      ['const KEY = randomToken(32);', 'C8 module-scope a random/crypto helper'],
      ['export const H = sha256Hex("x");', 'C8 module-scope a random/crypto helper'],
      ['const cfg = { key: randomToken(), n: 1 };', 'C8 module-scope a random/crypto helper'],
      ['setInterval(tick, 1000);', 'C8 module-scope a timer'],
      ['const t = setTimeout(() => undefined, 5);', 'C8 module-scope a timer'],
      ['const s = AbortSignal.timeout(1000);', 'C8 module-scope a timer'],
      ['const STARTED = Date.now();', 'C8 module-scope a clock (frozen at module load)'],
      ['const BOOT = new Date();', 'C8 module-scope a clock (frozen at module load)'],
      ['export default { id: crypto.randomUUID(), create: () => 1 };', 'C8 module-scope random values'],
    ]);
    expectClean('C8', [
      'export function create(h: H) { return { at: h.now(), id: crypto.randomUUID() }; }',
      'export const create = (h: H) => ({ at: Date.now() + h.now() });', 'const make = async () => { const t = setTimeout(f, 1); return sha256Hex("x") + t; };',
      'class S { now = Date.now(); m(): void { setTimeout(f, 1); } }', 'function d(a: string = randomToken(), b = Date.now()) { return a + b; }',
      "const s = 'crypto.randomUUID()'; // Date.now()", 'export const TABLE = { page: 50, deadlineMs: 20_000 } as const;',
    ]);
  });

  it('the module-scope copy in scan-lib is the rule of source-scan.test.ts (its call list appears there verbatim)', () => {
    const original = Object.entries(import.meta.glob('/test/security/source-scan.test.ts', { query: '?raw', import: 'default', eager: true }))[0]?.[1] ?? '';
    expect(original.length).toBeGreaterThan(0);
    // Once source-scan.test.ts imports the rule from scan-lib instead of defining it, this guard is moot and says so.
    if (/const MODULE_SCOPE_CALLS\b/.test(original)) {
      for (const { re } of MODULE_SCOPE_CALLS) expect(original, re.source).toContain(re.source);
      for (const frag of ['deferredRanges(code)', 'ranges.some(([a, b]) => i >= a && i < b)', '/\\bfunction\\s*\\*?\\s*$/', 'ranges.some(([a]) => a === paren)']) expect(original, frag).toContain(frag);
    } else {
      expect(original).toMatch(/moduleScopeViolations|scanModuleScope/);
    }
    expect(deferredRanges('const f = () => 1;').length).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------------------------
// Hardening after the two independent reviews of P4b: C9 (unicode escapes, lexer tripwires), C1 import targets and file
// kinds, and destructuring coverage for C4 / C5.

describe('C9 unicode-escaped identifiers and lexer tripwires (precision)', () => {
  /** `name` with one character written as an escape: first char four-digit, first char braced, a middle char four-digit. */
  const escaped = (name: string): string[] => {
    const mid = Math.floor(name.length / 2);
    const hex = (c: string, pad: number): string => c.charCodeAt(0).toString(16).padStart(pad, '0');
    return [`\\u${hex(name[0]!, 4)}${name.slice(1)}`, `\\u{${hex(name[0]!, 1)}}${name.slice(1)}`, `${name.slice(0, mid)}\\u${hex(name[mid]!, 4)}${name.slice(mid + 1)}`];
  };
  const NAMES = ['fetch', 'globalThis', 'constructor', 'env', 'process'];

  it('flags an escaped fetch, globalThis, constructor, env and process, in both forms, in every position', () => {
    const E = 'C9 unicode escape (\\u) in code: an escaped identifier';
    for (const name of NAMES) {
      for (const id of escaped(name)) {
        expectFlagged('C9', [
          [`export const go = (u: string) => ${id}(u);`, E], [`const x = ${id};`, E], [`const x = obj.${id};`, E], [`const { ${id}: f } = h;`, E],
          [`const t = \`\${${id}}\`;`, E], [`const o = { ${id}: 1 };`, E],
        ]);
      }
    }
    // The review's exact file, and the escape inside an otherwise compliant model connector.
    expectFlagged('C9', [
      ['export const go = (u: string) => \\u0066etch(u);', E], ['const g = \\u{67}lobalThis;', E], ['const F = value.\\u0063onstructor;', E],
      ['const e = \\u0065nv;', E], ['const p = \\u0070rocess;', E], ["const s = 'a'; const f = \\u0066etch(s);", E], ['const r = /a/; const f = \\u0066etch(r);', E],
    ]);
    expect(labels(CONN, MODEL_CONNECTOR.replace('const PAGE = 50;', 'const PAGE = 50;\nconst r = \\u0066etch("https://x.example");')).some((l) => l.startsWith('C9 unicode escape'))).toBe(true);
    count('model', 'flagged');
  });

  it('does not flag the same sequences inside a string, a template, a regex literal or a comment', () => {
    for (const name of NAMES) {
      for (const id of escaped(name)) {
        expectClean('C9', [
          `const s = '${id}';`, `const s = "${id}";`, `const s = \`${id}\`;`, `const s = \`a \${b} ${id} \${c}\`;`, `const r = /${id}/g;`, `const r = /[${id}]+/u;`,
          `const t = h.test(/${id}/);`, `if (!/${id}/.test(v)) throw new Error('x');`, `// ${id}\nconst a = 1;`, `/* ${id} */ const a = 1;`, `const a = 1; // ${id}(u)`,
        ]);
      }
    }
    expectClean('C9', [
      'const RE = /[\\u0000-\\u001f\\u007f-\\u009f]/;', 'const bad = !/[\\u0000\\r\\n]/.test(f);', "const t = s.replace(/\\u301A/g, '[');", "const s = `${a}\\u001f${b}`;",
      "if (user.includes('\\u0000')) throw new Error('x');", "const s = 'a \\\\u0066 b';", 'const r = [/\\u0041/, /\\u{42}/u];',
    ]);
  });

  it('flags a division the lexer would read as a regex literal (it blanks real code up to the next slash)', () => {
    const T = 'C9 lexer-confusing division';
    expectFlagged('C9', [
      ['let a = 1;\na++ / 2; fetch(u); a++ / 2;', T], ['let a = 1;\na-- / 2; const g = globalThis; a-- / 2;', T], ['const x = i++/2; const y = j++/3;', T],
      ['const x = m.get(k)! / 2; const y = m.get(j)! / 3;', T], ['const x = v! / 2;', T], ['const x = o.in / 2; const y = o.of / 3;', T],
      ['const x = o?.delete / 2;', T], ['const x = o.return / 2; const y = o.typeof / 3;', T], ['const of = 4; const x = of / 2;', T],
    ]);
    // It is real: the lexer hides the fetch in the first one from the identifier rule.
    expect(labels(CONN, 'let a = 1;\na++ / 2; fetch(u); a++ / 2;').filter((l) => l.startsWith('C2'))).toEqual([]);
    expectClean('C9', [
      'const x = a / 2; const y = (a++) / 2; const z = (b--) / 3;', 'const x = (a + 1) / 2; const y = arr.at(0)! + 1; const z = f(x) / g(y);',
      'const ok = !/[a-z]/.test(v); const n = x != /re/ ? 1 : 2;', 'const t = a! + b!; const u = a!.b; const w = a! == b;', 'const i = j++; const k = --j; const l = j++ + 1;',
      'const x = o.index / 2; const y = o.interval / 4; const s = o.of(1);', '// a++ / 2\nconst a = 1;', "const s = 'a++ / 2';",
    ]);
  });
});

describe('C1 import targets and file kinds (precision)', () => {
  const tree = (extra: Record<string, string> = {}): Map<string, string> => new Map([...FILES, ...Object.entries(extra)]);
  const targets = (src: string, files: ReadonlyMap<string, string>, file = CONN): string[] => connectorImportTargets(file, src, files).map((x) => x.rule);

  it('flags every relative specifier that names no .ts file in the scanned set, in every spelling', () => {
    const bare = tree();
    for (const src of [
      "import { go } from './helper.js';", "import { go } from './helper';", "import { go } from './helper.ts';", "import { go } from './sub/helper';", "import type { T } from './types';",
      "export { go } from './gone';", "export * from './gone';", "import './side-effect';", "const m = await import('./lazy');", "const m = require('./lazy');",
      "import { x } from './data.json';", "import { x } from './helper.mjs';", "import { z } from '../imap/index';", "import { x } from '../../gateway/kit';",
      "import { x } from '../../core/errors-missing';", "import{go}from'./helper.js';",
    ]) {
      expect(targets(src, bare), src).toHaveLength(1);
      expect(targets(src, bare)[0]).toContain('names no .ts file in the scanned set');
      count('C1t', 'flagged');
    }
    // A file in a sibling directory is not the file imported; the scanned set decides, not the path's shape.
    expect(targets("import { go } from './helper';", tree({ 'src/connectors/imap/helper.ts': 'export const go = 1;' }))).toHaveLength(1);
    expect(targets("import { go } from './helper';", tree({ 'src/connectors/icloud-mail/helper.js': 'export const go = 1;' }))).toHaveLength(1);
    count('C1t', 'flagged'); count('C1t', 'flagged');
    // Reported at the import's line.
    expect(connectorImportTargets(CONN, "import { z } from 'zod';\nimport { go } from './helper.js';", bare).map((x) => x.line)).toEqual([2]);
  });

  it('allows a relative specifier that resolves to a scanned .ts file, and ignores packages, other directories and comments', () => {
    const t = tree({
      'src/connectors/icloud-mail/helper.ts': 'export const go = 1;', 'src/connectors/icloud-mail/sub/index.ts': 'export const s = 1;', 'src/connectors/imap/index.ts': 'export const i = 1;',
      'src/gateway/kit.ts': 'export const kit = 1;', 'src/core/errors.ts-not': '',
    });
    for (const src of [
      "import { go } from './helper';", "import { go } from './helper.js';", "import { go } from './helper.ts';", "import type { go } from './helper';", "import { s } from './sub';",
      "import { s } from './sub/index';", "import { i } from '../imap/index';", "import { kit } from '../../gateway/kit';", "export { go } from './helper';",
      "const m = await import('./helper');", "import { z } from 'zod'; import { e } from '../../core/errors';", "// import './nowhere';\nconst s = \"import './nowhere'\";",
    ]) {
      expect(targets(src, t), src).toEqual([]);
      count('C1t', 'clean');
    }
    // Files outside src/connectors/ are not subject to it.
    expect(targets("import { go } from './nowhere';", t, 'src/auth/x.ts')).toEqual([]);
    count('C1t', 'clean');
    // The scanned set of the real tree contains no connector file, so a connector importing a sibling that does not exist is flagged today.
    expect(connectorImportTargets(CONN, "import { go } from './helper';", FILES)).toHaveLength(1);
    count('C1t', 'clean');
  });

  it('flags every file under src/connectors/ that is not a plain .ts file in a plain directory, and allows plain .ts files', () => {
    const bad = [
      'src/connectors/imap/helper.js', 'src/connectors/imap/helper.mjs', 'src/connectors/imap/helper.cjs', 'src/connectors/imap/data.json', 'src/connectors/imap/types.d.ts',
      'src/connectors/imap/deep/types.d.ts', 'src/connectors/imap/x.mts', 'src/connectors/imap/x.cts', 'src/connectors/imap/x.tsx', 'src/connectors/imap/x.TS', 'src/connectors/imap/x.ts.map',
      'src/connectors/imap/x.ts.js', 'src/connectors/imap/README.md', 'src/connectors/imap/Makefile', 'src/connectors/imap/.gitkeep', 'src/connectors/imap/.hidden.ts',
      'src/connectors/imap/.hidden.js', 'src/connectors/.cache/x.ts', 'src/connectors/imap/node_modules/x/index.js', 'src/connectors/imap/x.wasm', 'src/connectors/.DS_Store',
    ];
    for (const p of bad) {
      expect(connectorFilePathProblems([p]), p).toHaveLength(1);
      count('C1x', 'flagged');
    }
    const good = ['src/connectors/imap/index.ts', 'src/connectors/imap/x.test.ts', 'src/connectors/graph-calendar/deep/er/file.ts', 'src/connectors/imap/a.b.ts', 'src/connectors/_template/index.ts'];
    for (const p of good) {
      expect(connectorFilePathProblems([p]), p).toEqual([]);
      count('C1x', 'clean');
    }
    expect(connectorFilePathProblems([...good, ...bad])).toHaveLength(bad.length);
  });

  it('the real-tree glob lists dotfiles only with `exhaustive`, which is what lets the file-kind check see a hidden file', () => {
    // The glob that builds the scan set cannot see dotfiles; the exhaustive one can. Both are empty here (no connectors yet),
    // so the check is that the exhaustive form is the one in use and that a planted hidden path is reported.
    expect(connectorFilePathProblems([...ALL_CONNECTOR_FILES.keys(), 'src/connectors/imap/.x.js'])).toEqual(['src/connectors/imap/.x.js: a dotfile or dot-directory (the scan\'s glob skips it)']);
    // The proof that the glob option does what the check needs: the repository root holds a tracked dotfile, `.gitignore`.
    // The pattern `/*itignore` cannot match it unless dotfiles are included, so the plain glob (the one that builds the scan
    // set) returns nothing and the exhaustive one returns it.
    const plain = import.meta.glob('/*itignore', { query: '?raw', import: 'default', eager: true });
    const exhaustive = import.meta.glob('/*itignore', { query: '?raw', import: 'default', eager: true, exhaustive: true });
    expect(Object.keys(plain)).toEqual([]);
    expect(Object.keys(exhaustive)).toEqual(['/.gitignore']);
  });
});

describe('C4 constructor / prototype as names and quoted keys, C5 computed keys in destructuring (precision)', () => {
  it('C4 flags the bare words constructor and prototype and quoted keys, in patterns, literals, types and calls', () => {
    const W = (n: string): string => `C4 prototype traversal (${n} as a name)`;
    expectFlagged('C4d', [
      ['const { constructor: F } = () => 0;', W('constructor')], ['const { constructor } = x;', W('constructor')], ['const { a, constructor: F, b } = x;', W('constructor')],
      ['const { prototype: p } = Foo;', W('prototype')], ['function f({ constructor: F }: X) { return F; }', W('constructor')], ['const f = ({ prototype: p }: X) => p;', W('prototype')],
      ['const o = { constructor: 1 };', W('constructor')], ['const o = { prototype: Foo };', W('prototype')], ['const o = { constructor() { return 1; } };', W('constructor')],
      ['class A { x = { constructor() {} }; }', W('constructor')], ['class A { m() { constructor("x"); } }', W('constructor')], ['const F = constructor;', W('constructor')],
      ['type T = { constructor: unknown };', W('constructor')], ['interface I { prototype: unknown }', W('prototype')], ['let constructor = 1;', W('constructor')],
      ['for (const { constructor: F } of xs) use(F);', W('constructor')], ['({ constructor: F } = h);', W('constructor')], ['const { a: { constructor: F } } = h;', W('constructor')],
      ['const { constructor: F = fallback } = h;', W('constructor')], ['export const { constructor: F } = h;', W('constructor')],
      ['class A { constructor() {} }\nconst { constructor: F } = a;', W('constructor')],
      // quoted keys
      ["const { 'constructor': F } = () => 0;", 'C4 prototype traversal (quoted key constructor)'], ['const { "constructor": F } = fn;', 'C4 prototype traversal (quoted key constructor)'],
      ["const { 'prototype': p } = Foo;", 'C4 prototype traversal (quoted key prototype)'], ["const o = { a: 1, 'prototype': 2 };", 'C4 prototype traversal (quoted key prototype)'],
      ["const o = { '__proto__': x };", 'C4 prototype traversal (quoted key __proto__)'], ["const { 'getPrototypeOf': g } = Object;", 'C4 prototype traversal (quoted key getPrototypeOf)'],
      ["class A { 'constructor'() {} }", 'C4 prototype traversal (quoted key constructor)'], ["const o = {\n  'constructor': 1,\n};", 'C4 prototype traversal (quoted key constructor)'],
      ["const o = { 'constr\\u0075ctor': F };", 'C4 escaped quoted object key'], ["const { 'constr\\x75ctor': F } = fn;", 'C4 escaped quoted object key'],
      ["const o = { a: 1, 'a\\nb': 2 };", 'C4 escaped quoted object key'],
      ["const { 'fetch': f } = h;", "C2 banned identifier fetch (quoted key)"], ['const { "env": e } = d;', 'C2 banned identifier env (quoted key)'],
      ["const o = { 'process': 1 };", 'C2 banned identifier process (quoted key)'],
    ]);
  });

  it('C4 does not flag a class constructor declaration, longer names, array elements, ternary arms, case labels, other keys, comments or strings', () => {
    expectClean('C4d', [
      'class A { constructor(private readonly x: number) {} m(): number { return this.x; } }', 'class B extends A { constructor() { super(1); } }',
      'class C<T> extends D<T> implements I { constructor(readonly t: T) { super(); } }', 'export default class { constructor() {} }', 'abstract class E { protected constructor() {} }',
      'class F {\n  constructor(a: number)\n  constructor(a: string)\n  constructor(a: unknown) { void a; }\n}', 'const K = class extends Base { constructor() { super(); } };',
      'const a = x.constructorName; const b = x.prototypeId; const constructors = []; const prototypes = 1; const myconstructor = 2;',
      "const o = { 'content-type': 'x', 'a b': 1, 'constructors': 1, 'prototypes': 2 };", "const x = ['constructor', 'prototype']; const t = cond ? 'constructor' : 'prototype';",
      "switch (k) { case 'constructor': return 1; case 'prototype': return 2; default: return 3; }", "const s = 'constructor'; const t = `prototype`; const u = k === 'constructor';",
      '// { constructor: F } and { \'prototype\': p }\nconst a = 1;', "const msg = 'the constructor and prototype are banned';", 'const re = /constructor|prototype/;',
      'const o = { a: 1, b: 2 }; const { a, b } = o; const { a: x1, b: y1 } = o;',
    ]);
  });

  it('C5 flags a computed key in a destructuring pattern (declaration, assignment, parameter, loop, nested), and not literal keys, literals or types', () => {
    const C5 = 'C5 bracket access';
    expectFlagged('C5d', [
      ['const { [k]: v } = handle;', C5], ["const { ['constr' + 'uctor']: F } = () => 0;", C5], ["const { ['a' + b]: v } = h;", C5], ['const { [`k${i}`]: v } = h;', C5],
      ['const { a, [k]: v, ...rest } = h;', C5], ['const { a: { [k]: v } } = h;', C5], ['let v; ({ [k]: v } = h);', C5], ['let v; ({ a, [k]: v } = h);', C5],
      ['for (const { [k]: v } of list) use(v);', C5], ['const f = ({ [k]: v }) => v;', C5], ['function f({ [k]: v }: Rec) { return v; }', C5],
      ['function f(a: number, { [k]: v }: Rec) { return v + a; }', C5], ['const f = async ({ [k]: v }: Rec): Promise<number> => v;', C5], ['const { [k]: v }: Rec = h;', C5],
      ['const [{ [k]: v }] = list;', C5], ['xs.map(({ [key]: v }) => v);', C5], ['class A { m({ [k]: v }: Rec) { return v; } }', C5], ['const { [k as string]: v } = h;', C5],
      ['const { [i + 1]: v } = h;', C5], ['const { [String(k)]: v } = h;', C5], ['const { [k]: v = 1 } = h;', C5], ['export const { [k]: v } = h;', C5],
      ['const { a: [{ [k]: v }] } = h;', C5], ['function f({ a: { [k]: v } }: R) { return v; }', C5],
      ["const { [x ? 'a' : 'b']: v } = h;", C5], ['const { [\n  k\n]: v } = h;', C5],
    ]);
    expectClean('C5d', [
      'const o = { [k]: 1 };', 'const o = { a, [k]: v, b };', 'f({ [k]: v });', 'f(a, { [k]: v });', 'const o = { a: { [k]: 1 } };', 'const g = () => ({ [k]: v });',
      "const { ['a']: v } = h;", 'const { [0]: v } = h;', "const { [`lit`]: v } = h;", 'const { a: x, b } = h;', 'const [a, b] = list;', 'const [[a, b], c] = l;',
      'interface R { [k: string]: number }', 'type R = { [k: string]: number };', 'type M = { readonly [K in Keys]: boolean };', 'type S = { [key: number]: string; a: 1 };',
      'const o = x ? { [k]: 1 } : { [k]: 2 };', 'const o = cond ? { [k]: 1 } : y;', 'function f(): R { return { [k]: v }; }', 'const a = [[k], [j]];',
      'const m = items.map((x) => ({ [x.id]: x }));', 'if (f({ [k]: v })) { g(); }', 'const o = { ...base, [k]: v };', 'const o = Object.fromEntries(list.map((x) => [x.id, x]));',
      'const t = x.a({ [k]: 1 }, { [j]: 2 });', 'foo(() => { const o = { [k]: 1 }; return o; });', 'const { a = { [0]: 1 } } = h;',
    ]);
  });
});

// ---------------------------------------------------------------------------------------------
// The cloudflare:* ban

describe('the cloudflare:* ban in src/connectors/, src/gateway/ and src/categories/ (precision)', () => {
  const FORMS = [
    "import { connect } from 'cloudflare:sockets';", "import { DurableObject } from 'cloudflare:workers';", "import type { Env } from 'cloudflare:workers';",
    "import { env } from 'cloudflare:workers';", "import * as cf from 'cloudflare:workers';", "import cf from 'cloudflare:workers';", "import 'cloudflare:workers';",
    "import{connect}from'cloudflare:sockets'", 'import*as cf from"cloudflare:workers"', "export { env } from 'cloudflare:workers';",
    "export * from 'cloudflare:workers';", "export type { Env } from 'cloudflare:workers';", "const cf = await import('cloudflare:workers');",
    'const cf = await import(`cloudflare:sockets`);', "const cf = require('cloudflare:workers');", "import {\n  WorkerEntrypoint,\n} from 'cloudflare:workers';",
    "import { x } from 'cloudflare:email';", "import { x } from 'cloudflare:test';",
  ];

  it('flags every spelling in each of the three directories', () => {
    for (const file of ['src/connectors/imap/index.ts', 'src/gateway/send.ts', 'src/gateway/sessions/imap.ts', 'src/categories/mail/module.ts', 'src/categories/mail/dto.ts']) {
      for (const src of FORMS) {
        count('CF', 'flagged');
        expect(cloudflareBan(file, src).map((x) => x.rule), `${file}: ${src}`).toEqual([expect.stringMatching(/^CF cloudflare:\* import in src\/(connectors|gateway|categories)\/: cloudflare:/)]);
      }
    }
    // A connector hits the import allowlist too.
    expect(labels(CONN, "import { connect } from 'cloudflare:sockets';")).toContain('C1 import of cloudflare:sockets is not allowed (only zod; no cloudflare:*, node:* or other package)');
  });

  it('does not flag other directories, comments, strings, look-alike specifiers or `from` words', () => {
    for (const [file, src] of [
      ['src/core/egress.ts', "import { connect } from 'cloudflare:sockets';"], ['src/state/bridge-state.ts', "import { DurableObject } from 'cloudflare:workers';"],
      ['src/index.ts', "import { WorkerEntrypoint } from 'cloudflare:workers';"], ['src/auth/front.ts', "import type { Env } from 'cloudflare:workers';"],
      ['src/gateway/x.ts', "// import { connect } from 'cloudflare:sockets';"], ['src/gateway/x.ts', "const s = \"import { env } from 'cloudflare:workers'\";"],
      ['src/gateway/x.ts', "import { x } from './cloudflare';"], ['src/gateway/x.ts', "import { x } from 'cloudflare-utils';"],
      ['src/gateway/x.ts', "import { x } from '../cloudflare:thing/x';"], ['src/categories/mail/x.ts', 'const note = `we never import cloudflare:workers here`;'],
      ['src/connectors/imap/index.ts', "import type { X } from '../../gateway/contract'; const cloudflare = 1; Array.from('cloudflare:workers');"],
      ['src/gateway/x.ts', "export const from = 'cloudflare:workers';"], ['src/gateway/contract.ts', 'export type Json = null | string;'],
    ] as const) {
      count('CF', 'clean');
      expect(cloudflareBan(file, src), `${file}: ${src}`).toEqual([]);
    }
  });
});

// ---------------------------------------------------------------------------------------------
// A compliant connector passes every rule

/** A synthetic connector shaped like the contract's examples; every rule must accept it. */
const MODEL_CONNECTOR = [
  "import { asLocal, defineConnector, statusToError } from '../../gateway/kit';",
  "import type { ConnectorHandles, ImapFolder, ImapReadSession, LocalId } from '../../gateway/contract';",
  "import type { MailMessageDto } from '../../categories/mail/dto';",
  "import { BridgeError } from '../../core/errors';",
  "import { parseMessage } from '../../protocols/mime/parse';",
  "import { decodeUtf7 } from '../../protocols/imap/utf7.ts';",
  "import { parseXml } from '../../protocols/dav/xml';",
  "import { z } from 'zod';",
  "import { imapBase } from '../imap/index';",
  "import { cleanFolder } from './folders';",
  '',
  '// A connector never calls fetch(), reads env or touches process.env; it only uses its handles. console.log is banned too.',
  'export const SETTINGS = z.object({ host: z.string().max(253), connectTimeoutMs: z.number().int().max(30_000) }).strict();',
  'const PAGE = 50;',
  'const FLAGS = { seen: "\\\\Seen", flagged: "\\\\Flagged" } as const;',
  '',
  'export function create(h: ConnectorHandles<z.infer<typeof SETTINGS>>) {',
  '  const self2 = h.account.selfAddresses;                              // a longer identifier, not `self`',
  '  const folders = async (s: ImapReadSession): Promise<ImapFolder[]> => (await s.folders()).map(cleanFolder);',
  '  return Object.freeze({',
  '    async listFolders(): Promise<ImapFolder[]> {',
  '      if (h.imap === undefined) throw new BridgeError("unsupported", { reason: "no_imap" });',
  '      return h.imap("read", folders);',
  '    },',
  '    async getMessage(id: LocalId): Promise<MailMessageDto> {',
  '      const [uid] = [Number(id)];',
  '      const first = self2.at(0);',
  '      const res = await h.http({ method: "GET", route: "message", path: `/messages/${encodeURIComponent(String(uid))}` });',
  '      const err = statusToError(res);',
  '      if (err !== null) throw err;',
  '      const retry = res.headers["retry-after"];',
  '      h.log.info("get_message", { first, retry, at: h.now() });',
  '      for (const [k, v] of Object.entries(res.headers)) { if (k.length > 100 || v.length > 1000) break; }',
  '      const decoded = decodeUtf7(res.body ?? "");',
  '      void [parseMessage, parseXml, imapBase, asLocal, defineConnector, PAGE, FLAGS, decoded];',
  '      return { id } as unknown as MailMessageDto;',
  '    },',
  '  });',
  '}',
  '',
].join('\n');

describe('a compliant model connector passes every rule', () => {
  it('src/connectors/icloud-mail/index.ts (synthetic) has no violation, and the rules catch each way of breaking it', () => {
    expect(connectorRules(CONN, MODEL_CONNECTOR)).toEqual([]);
    expect(cloudflareBan(CONN, MODEL_CONNECTOR)).toEqual([]);
    count('model', 'clean');
    // The fixture really uses what it claims: imports of each allowed kind.
    const spec = moduleRefsOf(stripSource(MODEL_CONNECTOR)).map((r) => `${r.typeOnly ? 'type ' : ''}${r.spec}`);
    expect(spec).toEqual([
      '../../gateway/kit', 'type ../../gateway/contract', 'type ../../categories/mail/dto', '../../core/errors', '../../protocols/mime/parse',
      '../../protocols/imap/utf7.ts', '../../protocols/dav/xml', 'zod', '../imap/index', './folders',
    ]);
    // Each single mutation of the model is caught by the rule it should be caught by.
    const mutate = (from: string, to: string): string => { expect(MODEL_CONNECTOR).toContain(from); return MODEL_CONNECTOR.replace(from, to); };
    for (const [from, to, expected] of [
      ["import { z } from 'zod';", "import { z } from 'zod';\nimport { SmtpClient } from '../../protocols/smtp/client';", 'C1 import of the SMTP client'],
      ["import { z } from 'zod';", "import { z } from 'zod';\nimport { icalToEvent } from '../../protocols/ical/ical-map';", 'outside CONNECTOR_SAFE_PROTOCOLS'],
      ['import type { ConnectorHandles,', 'import { type ConnectorHandles,', 'gateway/contract must be `import type`'],
      ["import { z } from 'zod';", "import { z } from 'zod';\nimport { other } from '../graph-mail/index';", 'another connector'],
      ["import { z } from 'zod';", "import { z } from 'zod';\nimport { createEgress } from '../../../src/core/egress';", 'src/core/egress is not on the connector allowlist'],
      ['const PAGE = 50;', 'const PAGE = 50;\nconst r = await fetch("https://x.example");', 'C2 banned identifier fetch'],
      ['const PAGE = 50;', 'const PAGE = 50;\nconst k = (h as any)["env"];', 'C2 banned identifier env (quoted key)'],
      ['const PAGE = 50;', 'const PAGE = 50;\nconst load = (n: string) => import(n);', 'C3 computed import( specifier'],
      ['const PAGE = 50;', 'const PAGE = 50;\nconst p = Object.getPrototypeOf(h);', 'C4 prototype traversal (getPrototypeOf)'],
      ['const first = self2.at(0);', 'const first = self2[0 + uid];', 'C5 bracket access with a non-literal key'],
      ['const PAGE = 50;', 'const PAGE = 50;\nexport const __reset = () => undefined;', 'C6 `__`-prefixed export'],
      ['const PAGE = 50;', 'const PAGE = 50;\nconsole.log(PAGE);', 'C7 console'],
      ['const PAGE = 50;', 'const PAGE = 50;\nconst BOOT = Date.now();', 'C8 module-scope a clock (frozen at module load)'],
    ] as const) {
      expect(labels(CONN, mutate(from, to)).some((l) => l.includes(expected)), `${to}\n  expected ${expected}`).toBe(true);
      count('model', 'flagged');
    }
    expect(cloudflareBan(CONN, mutate("import { z } from 'zod';", "import { z } from 'zod';\nimport { connect } from 'cloudflare:sockets';")).length).toBe(1);
    count('model', 'flagged');
  });
});

// ---------------------------------------------------------------------------------------------
// The rules hold for the real tree

/**
 * Every file under src/connectors/ that exists, whatever its extension, INCLUDING dotfiles and dot-directories
 * (`exhaustive`: the plain glob that builds the scan set skips them, so `src/connectors/imap/.x.js` would be invisible).
 */
const ALL_CONNECTOR_FILES: ReadonlyMap<string, string> = new Map(
  Object.entries(import.meta.glob('/src/connectors/**/*', { query: '?raw', import: 'default', eager: true, exhaustive: true })).map(([k, v]) => [k.replace(/^\//, ''), v]),
);
const CONNECTOR_FILES: ReadonlyMap<string, string> = new Map([...FILES].filter(([f]) => f.startsWith(CONNECTOR_DIR)));

describe('the connector rules hold for the real tree (src/connectors/** is scanned automatically when files appear)', () => {
  it('every file under src/connectors/ is a .ts file in the scan set, and passes every connector rule', () => {
    expect(connectorFilePathProblems(ALL_CONNECTOR_FILES.keys()), 'only plain .ts files in plain directories may live under src/connectors/ (anything else would escape the scan)').toEqual([]);
    expect([...CONNECTOR_FILES.keys()].sort()).toEqual([...ALL_CONNECTOR_FILES.keys()].sort());
    expect(runRule(CONNECTOR_FILES, connectorRules)).toEqual([]);
    // C1: every relative import of every connector file names a .ts file in the scan set.
    expect(runRule(CONNECTOR_FILES, (f, s) => connectorImportTargets(f, s, FILES))).toEqual([]);
    // The rules dispatch on the path: run over the whole of src/ they ignore every file outside src/connectors/.
    expect(runRule(FILES, connectorRules)).toEqual([]);
  });

  it('the cloudflare:* ban holds for src/connectors/, src/gateway/ and src/categories/', () => {
    expect(runRule(FILES, cloudflareBan)).toEqual([]);
    // Not vacuous: src/gateway/ exists today and is in scope.
    expect([...FILES.keys()].filter((f) => f.startsWith('src/gateway/')).length).toBeGreaterThan(0);
    // This list is the three directories the design names. source-scan.test.ts's NO_CLOUDFLARE_DIRS should be consolidated
    // with it later (this file does not edit that list).
    expect([...CLOUDFLARE_BAN_DIRS]).toEqual(['src/connectors/', 'src/gateway/', 'src/categories/']);
  });

  it('the rules are not vacuous: a violating file placed in the tree is reported with its path and line', () => {
    const planted = new Map(CONNECTOR_FILES);
    planted.set('src/connectors/imap/bad.ts', "import { ok } from '../../gateway/kit';\nexport const x = fetch(ok);\n");
    expect(runRule(planted, connectorRules)).toEqual(['src/connectors/imap/bad.ts:2 C2 banned identifier fetch']);
  });

  it('every protocol module the pinned list names exists, and gateway/contract holds types only (why C1 demands `import type`)', () => {
    for (const m of PINNED_SAFE_PROTOCOLS) expect(FILES.has(`${m}.ts`), m).toBe(true);
    expect(FILES.has('src/gateway/contract.ts')).toBe(true);
    expect(FILES.has('src/core/errors.ts')).toBe(true);
    expect(stripSource(FILES.get('src/gateway/contract.ts')!).code).not.toMatch(/\bexport\s+(?:const|let|var|function|class|enum)\b/);
  });
});

describe('self-check coverage', () => {
  it('every rule has flagged and clean self-checks (minimum counts)', () => {
    const MIN: Record<string, { flagged: number; clean: number }> = {
      C0: { flagged: 4, clean: 4 }, C1: { flagged: 100, clean: 50 }, C2: { flagged: 100, clean: 10 }, C3: { flagged: 8, clean: 5 }, C4: { flagged: 25, clean: 8 },
      C5: { flagged: 20, clean: 15 }, C6: { flagged: 18, clean: 8 }, C7: { flagged: 8, clean: 5 }, C8: { flagged: 10, clean: 6 },
      CF: { flagged: 80, clean: 10 }, closure: { flagged: 15, clean: 7 }, model: { flagged: 12, clean: 1 },
      C9: { flagged: 70, clean: 60 }, C1t: { flagged: 14, clean: 10 }, C1x: { flagged: 18, clean: 5 }, C4d: { flagged: 25, clean: 16 }, C5d: { flagged: 20, clean: 25 },
    };
    for (const [rule, min] of Object.entries(MIN)) {
      expect(tally[rule]?.flagged ?? 0, `${rule} flagged`).toBeGreaterThanOrEqual(min.flagged);
      expect(tally[rule]?.clean ?? 0, `${rule} clean`).toBeGreaterThanOrEqual(min.clean);
    }
  });
});
