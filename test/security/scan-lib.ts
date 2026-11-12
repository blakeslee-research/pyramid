// The source scanner's library (extracted unchanged from test/security/source-scan.test.ts in P4b, so other rule files
// can be written against the same lexer, import resolution and file set):
//  - SRC_FILES: every src/**/*.ts file, loaded raw (path without the leading '/');
//  - stripSource: a small lexer that blanks comments (`noComments`) and also the contents of string, template and regex
//    literals (`code`), so a rule never fires on a comment or on text held in a literal;
//  - importsOf / resolveSpec / relativeSpec / isReexportOnly: import statements and module paths;
//  - deferredRanges / matchingBracket: bracket structure of lexed code;
//  - Violation, matchAll, lineOf, runRule: the rule runner (a rule maps one file to its violations).
// The rules themselves stay in the files that own them (source-scan.test.ts and later rule files).

declare global {
  interface ImportMeta {
    glob(pattern: string, options: { query: '?raw'; import: 'default'; eager: true }): Record<string, string>;
  }
}

const RAW = import.meta.glob('/src/**/*.ts', { query: '?raw', import: 'default', eager: true });
/** Every src/**\/*.ts file, raw, keyed by its path relative to the repository root ('src/core/egress.ts'). */
export const SRC_FILES: ReadonlyMap<string, string> = new Map(Object.entries(RAW).map(([k, v]) => [k.replace(/^\//, ''), v]));

// ---------------------------------------------------------------------------------------------
// Lexer

export interface Stripped {
  /** Comments blanked; string, template and regex literals kept verbatim. */
  noComments: string;
  /** Comments blanked and the contents of every literal blanked (delimiters and `${…}` code kept). */
  code: string;
}

const REGEX_KEYWORDS = new Set(['return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'new', 'delete', 'void', 'throw', 'instanceof', 'yield', 'await']);
const blank = (s: string): string => s.replace(/[^\n]/g, ' ');

export function stripSource(src: string): Stripped {
  let nc = '';
  let code = '';
  let i = 0;
  let depth = 0;
  const tplStack: number[] = [];
  let prevSig = '';
  let prevWord = '';
  const out = (s: string, inCode: string = s): void => { nc += s; code += inCode; };

  const readTemplate = (): void => {
    let raw = '';
    while (i < src.length) {
      const c = src[i]!;
      if (c === '\\') { raw += src.slice(i, i + 2); i += 2; continue; }
      if (c === '`') { out(`${raw}\``, `${blank(raw)}\``); i++; prevSig = '`'; prevWord = ''; return; }
      if (c === '$' && src[i + 1] === '{') {
        out(`${raw}\${`, `${blank(raw)}\${`);
        i += 2;
        tplStack.push(depth);
        depth++;
        prevSig = '{';
        prevWord = '';
        return;
      }
      raw += c;
      i++;
    }
    out(raw, blank(raw));
  };

  while (i < src.length) {
    const c = src[i]!;
    const d = src[i + 1];
    if (c === '/' && d === '/') {
      const j = src.indexOf('\n', i);
      const end = j < 0 ? src.length : j;
      const s = blank(src.slice(i, end));
      out(s, s);
      i = end;
      continue;
    }
    if (c === '/' && d === '*') {
      const j = src.indexOf('*/', i + 2);
      const end = j < 0 ? src.length : j + 2;
      const s = blank(src.slice(i, end));
      out(s, s);
      i = end;
      continue;
    }
    if (c === "'" || c === '"') {
      let j = i + 1;
      while (j < src.length && src[j] !== c && src[j] !== '\n') j += src[j] === '\\' ? 2 : 1;
      const lit = src.slice(i, j + 1);
      out(lit, `${c}${blank(lit.slice(1, -1))}${lit.length > 1 ? lit.slice(-1) : ''}`);
      i = j + 1;
      prevSig = c;
      prevWord = '';
      continue;
    }
    if (c === '`') {
      out('`');
      i++;
      readTemplate();
      continue;
    }
    if (c === '/' && (prevSig === '' || '(,=:[!&|?{};+-*%<>~^'.includes(prevSig) || REGEX_KEYWORDS.has(prevWord))) {
      let j = i + 1;
      let inClass = false;
      while (j < src.length && src[j] !== '\n') {
        const ch = src[j]!;
        if (ch === '\\') { j += 2; continue; }
        if (ch === '[') inClass = true;
        else if (ch === ']') inClass = false;
        else if (ch === '/' && !inClass) break;
        j++;
      }
      j++;
      while (j < src.length && /[a-z]/.test(src[j]!)) j++;
      const lit = src.slice(i, j);
      out(lit, `/${blank(lit.slice(1))}`);
      i = j;
      prevSig = ')';
      prevWord = '';
      continue;
    }
    if (c === '{') depth++;
    if (c === '}') {
      depth--;
      if (tplStack.length > 0 && tplStack[tplStack.length - 1] === depth) {
        tplStack.pop();
        out('}');
        i++;
        readTemplate();
        continue;
      }
    }
    out(c);
    if (/[A-Za-z0-9_$]/.test(c)) {
      prevWord = /[A-Za-z0-9_$]/.test(src[i - 1] ?? '') ? prevWord + c : c;
      prevSig = c;
    } else if (!/\s/.test(c)) {
      prevWord = '';
      prevSig = c;
    }
    i++;
  }
  return { noComments: nc, code };
}

// ---------------------------------------------------------------------------------------------
// Imports

export interface ImportRef { spec: string; typeOnly: boolean; line: number }

export function importsOf(noComments: string): ImportRef[] {
  const refs: ImportRef[] = [];
  const lineAt = (idx: number): number => noComments.slice(0, idx).split('\n').length;
  const stat = /(?:^|[;\n}])\s*(import|export)\s+(type\s+)?([^'";]*?)\s*from\s*(['"])([^'"\n]+)\4/g;
  for (const m of noComments.matchAll(stat)) {
    const clause = m[3] ?? '';
    // `import { type A, type B } from` is not `import type`: the module may still be loaded.
    refs.push({ spec: m[5]!, typeOnly: m[2] !== undefined, line: lineAt(m.index ?? 0) });
    void clause;
  }
  for (const m of noComments.matchAll(/(?:^|[;\n}])\s*import\s*(['"])([^'"\n]+)\1/g)) refs.push({ spec: m[2]!, typeOnly: false, line: lineAt(m.index ?? 0) });
  for (const m of noComments.matchAll(/(?<![\w.$])import\s*\(\s*(['"`])([^'"`\n]+)\1\s*\)/g)) refs.push({ spec: m[2]!, typeOnly: false, line: lineAt(m.index ?? 0) });
  for (const m of noComments.matchAll(/(?<![\w.$])require\s*\(\s*(['"`])([^'"`\n]+)\1\s*\)/g)) refs.push({ spec: m[2]!, typeOnly: false, line: lineAt(m.index ?? 0) });
  return refs;
}

/** Resolves a relative specifier against a file path ('src/a/b.ts' + '../c/d' → 'src/c/d'). */
export function resolveSpec(file: string, spec: string): string {
  if (!spec.startsWith('.')) return spec;
  const parts = file.split('/').slice(0, -1);
  for (const seg of spec.split('/')) {
    if (seg === '.' || seg === '') continue;
    if (seg === '..') parts.pop();
    else parts.push(seg);
  }
  return parts.join('/').replace(/\.(ts|js)$/, '');
}

/** The relative specifier from `file` to module `target` ('src/dav/client.ts' + 'src/protocols/dav/client' → '../protocols/dav/client'). */
export function relativeSpec(file: string, target: string): string {
  const from = file.split('/').slice(0, -1);
  const to = target.split('/');
  let i = 0;
  while (i < from.length && i < to.length - 1 && from[i] === to[i]) i++;
  const up = from.length - i;
  return `${up === 0 ? './' : '../'.repeat(up)}${to.slice(i).join('/')}`;
}

/** True when the source (comments already removed) is nothing but `export … from '…'` re-export statements. */
export function isReexportOnly(noComments: string): boolean {
  const re = /\bexport\s+(?:type\s+)?(?:\*(?:\s+as\s+[\w$]+)?|\{[^{}]*\})\s*from\s*(['"])[^'"\n]+\1\s*;?/g;
  return re.test(noComments) && noComments.replace(re, '').trim() === '';
}

// ---------------------------------------------------------------------------------------------
// Rule runner

export interface Violation { file: string; line: number; rule: string }

export const lineOf = (text: string, idx: number): number => text.slice(0, idx).split('\n').length;

/** One violation per match of `re` in `text`, at the match's line. */
export function matchAll(file: string, text: string, re: RegExp, rule: string): Violation[] {
  return [...text.matchAll(re)].map((m) => ({ file, line: lineOf(text, m.index ?? 0), rule }));
}

/** `file:line rule`, the form every "holds for src/" assertion compares. */
export const formatViolation = (x: Violation): string => `${x.file}:${x.line} ${x.rule}`;

/** Runs one rule over every file, in the map's order, and returns its violations formatted. */
export function runRule(files: ReadonlyMap<string, string>, rule: (file: string, src: string) => Violation[]): string[] {
  const all: Violation[] = [];
  for (const [file, src] of files) all.push(...rule(file, src));
  return all.map(formatViolation);
}

// ---------------------------------------------------------------------------------------------
// Bracket structure

// Not `<`/`>`: before a brace they end a type (`): Promise<T> {`, a function body) or start one (`Map<{…}>`).
const EAGER_BEFORE_BRACE = new Set(['=', '(', ',', ':', '[', '?', '!', '&', '|', '+', '-', '*', '%', '~', '^']);
const EAGER_WORDS_BEFORE_BRACE = new Set(['default', 'return', 'yield', 'await', 'typeof', 'void', 'in', 'of']);

/** Byte ranges of `code` that are NOT evaluated at module load (see the module-scope rule in source-scan.test.ts). */
export function deferredRanges(code: string): [number, number][] {
  const pairs: { open: number; close: number; ch: string }[] = [];
  const stack: { open: number; ch: string }[] = [];
  for (let i = 0; i < code.length; i++) {
    const c = code[i]!;
    if (c === '(' || c === '[' || c === '{') stack.push({ open: i, ch: c });
    else if (c === ')' || c === ']' || c === '}') {
      const top = stack.pop();
      if (top !== undefined) pairs.push({ open: top.open, close: i, ch: top.ch });
    }
  }
  const prevSig = (i: number): { ch: string; word: string } => {
    let j = i - 1;
    while (j >= 0 && /\s/.test(code[j]!)) j--;
    if (j < 0) return { ch: '', word: '' };
    let k = j;
    while (k >= 0 && /[\w$]/.test(code[k]!)) k--;
    return { ch: code[j]!, word: code.slice(k + 1, j + 1) };
  };
  const nextSig = (i: number): string => {
    let j = i + 1;
    while (j < code.length && /\s/.test(code[j]!)) j++;
    return code.slice(j, j + 2);
  };
  const out: [number, number][] = [];
  for (const p of pairs) {
    if (p.ch === '{') {
      const before = prevSig(p.open);
      const arrowBody = code.slice(0, p.open).trimEnd().endsWith('=>');
      // Object literals (after `=`, `(`, `,`, `:` … or `export default`) are evaluated eagerly; every other brace
      // (function/method/arrow/class bodies, statement blocks) is treated as deferred.
      const literal = !arrowBody && ((before.word === '' && EAGER_BEFORE_BRACE.has(before.ch)) || EAGER_WORDS_BEFORE_BRACE.has(before.word));
      if (!literal) out.push([p.open, p.close + 1]);
    } else if (p.ch === '(') {
      // A parameter list: `) {`, `) =>` or `): Type` follows (function, method, arrow); its defaults are deferred.
      const n = nextSig(p.close);
      if (n.startsWith('{') || n === '=>' || n.startsWith(':')) out.push([p.open, p.close + 1]);
    }
  }
  // Arrow expression bodies: from `=>` to the end of the enclosing group or the next `;` at the same depth.
  for (let i = code.indexOf('=>'); i >= 0; i = code.indexOf('=>', i + 2)) {
    if (nextSig(i + 1).startsWith('{')) continue;
    let depth = 0;
    let j = i + 2;
    for (; j < code.length; j++) {
      const c = code[j]!;
      if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') {
        if (depth === 0) break;
        depth--;
      } else if (c === ';' && depth === 0) break;
    }
    out.push([i, j]);
  }
  return out;
}

/** Index of the bracket matching the one at `open` in `code` (literals already blanked), or -1. */
export function matchingBracket(code: string, open: number): number {
  const pairs: Record<string, string> = { '(': ')', '{': '}', '[': ']' };
  const close = pairs[code[open]!];
  if (close === undefined) return -1;
  let depth = 0;
  for (let i = open; i < code.length; i++) {
    const c = code[i]!;
    if (c === code[open]) depth++;
    else if (c === close && --depth === 0) return i;
  }
  return -1;
}

// ---------------------------------------------------------------------------------------------
// Added in P4b (workstream WF, for test/security/connector-rules.test.ts). Additive: nothing above changed.
//  - moduleRefsOf: every module reference of a file, parsed from lexed code so that compact spellings
//    (`import{a}from'x'`, `export*from"x"`) and computed `import()` / `require()` are seen too;
//  - resolveModuleFile / escapesRoot: specifier resolution against a file set, and the check for a path that climbs
//    out of the repository;
//  - valueImportClosure: the transitive closure of VALUE imports (type-only imports are erased and do not count);
//  - moduleScopeViolations: a copy of the module-scope rule of source-scan.test.ts (which cannot be imported without
//    registering that file's tests; connector-rules.test.ts pins the copy to the original).

export interface ModuleRef {
  /** The module specifier; null when it is not a plain string literal (a computed `import(x)` or `require(x)`). */
  spec: string | null;
  /** `import type …` / `export type … from`: the module is not loaded. `import { type A }` is NOT type-only. */
  typeOnly: boolean;
  line: number;
  form: 'import' | 'export-from' | 'side-effect' | 'dynamic' | 'require';
}

/** Every static, side-effect, dynamic and `require` reference of one lexed file, in source order. */
export function moduleRefsOf(s: Stripped): ModuleRef[] {
  const { noComments, code } = s;
  const refs: (ModuleRef & { at: number })[] = [];
  const specAt = (quote: number): string | null => {
    const end = noComments.indexOf(noComments[quote]!, quote + 1);
    if (end < 0) return null;
    const spec = noComments.slice(quote + 1, end);
    return spec.includes('\n') ? null : spec;
  };
  const keywords = [...code.matchAll(/(?<![\w$.])(import|export)(?![\w$])/g)].map((m) => ({ at: m.index ?? 0, end: (m.index ?? 0) + m[0].length, word: m[1]! }));
  // `… from '<spec>'`: the statement is the nearest `import` / `export` keyword before the `from`.
  for (const m of code.matchAll(/(?<![\w$.])from\s*(['"])/g)) {
    const at = m.index ?? 0;
    let kw: (typeof keywords)[number] | undefined;
    for (const k of keywords) { if (k.at < at) kw = k; else break; }
    const clause = kw === undefined ? '' : code.slice(kw.end, at).trim();
    const spec = specAt(at + m[0].length - 1);
    refs.push({ spec, typeOnly: /^type(?![\w$])\s*(?:[{*]|[A-Za-z_$])/.test(clause) && !/^type\s*,/.test(clause), line: lineOf(noComments, at), form: kw?.word === 'export' ? 'export-from' : 'import', at });
  }
  for (const m of code.matchAll(/(?<![\w$.])import\s*(['"])/g)) {
    refs.push({ spec: specAt((m.index ?? 0) + m[0].length - 1), typeOnly: false, line: lineOf(noComments, m.index ?? 0), form: 'side-effect', at: m.index ?? 0 });
  }
  for (const m of code.matchAll(/(?<![\w$.])(import|require)\s*\(/g)) {
    const at = m.index ?? 0;
    const lit = /^\s*(['"`])([^'"`\n$\\]*)\1\s*[,)]/.exec(noComments.slice(at + m[0].length));
    refs.push({ spec: lit === null ? null : lit[2]!, typeOnly: false, line: lineOf(noComments, at), form: m[1] === 'import' ? 'dynamic' : 'require', at });
  }
  return refs.sort((a, b) => a.at - b.at).map(({ at: _at, ...r }) => r);
}

/** The `.ts` file a relative specifier from `from` names (`x.ts`, or `x/index.ts`), or null (a package, or no such file). */
export function resolveModuleFile(files: ReadonlyMap<string, string>, from: string, spec: string): string | null {
  if (!spec.startsWith('.')) return null;
  const r = resolveSpec(from, spec);
  if (files.has(`${r}.ts`)) return `${r}.ts`;
  if (files.has(`${r}/index.ts`)) return `${r}/index.ts`;
  return null;
}

/** True when a relative specifier from `file` climbs above the repository root (`resolveSpec` quietly stops at the root). */
export function escapesRoot(file: string, spec: string): boolean {
  if (!spec.startsWith('.')) return false;
  let depth = file.split('/').length - 1;
  for (const seg of spec.split('/')) {
    if (seg === '..') { if (depth === 0) return true; depth--; } else if (seg !== '.' && seg !== '') depth++;
  }
  return false;
}

export interface ValueClosure {
  /** Every file reached through value imports (the entry included), with the file that first imported it (null for the entry). */
  modules: Map<string, string | null>;
  /** Every non-relative specifier (package, `node:`, `cloudflare:`), with the file that first imported it. */
  packages: Map<string, string>;
  /** Relative specifiers that name no file in the set, and computed `import()` / `require()` calls, with the importing file. */
  unresolved: Map<string, string>;
}

/**
 * The transitive closure of value imports from `entry` (type-only imports are erased and not followed). `expand`, when
 * given, decides per reached file whether to follow ITS imports: a file it rejects is recorded in `modules` but not
 * expanded, so the result is the frontier at which a policy stopped.
 */
export function valueImportClosure(files: ReadonlyMap<string, string>, entry: string, expand: (file: string) => boolean = () => true): ValueClosure {
  const out: ValueClosure = { modules: new Map([[entry, null]]), packages: new Map(), unresolved: new Map() };
  const queue = [entry];
  for (let i = 0; i < queue.length; i++) {
    const file = queue[i]!;
    if (!expand(file)) continue;
    for (const ref of moduleRefsOf(stripSource(files.get(file) ?? ''))) {
      if (ref.typeOnly) continue;
      if (ref.spec === null) { if (!out.unresolved.has('<computed>')) out.unresolved.set('<computed>', file); continue; }
      if (!ref.spec.startsWith('.')) { if (!out.packages.has(ref.spec)) out.packages.set(ref.spec, file); continue; }
      const target = resolveModuleFile(files, file, ref.spec);
      if (target === null) { if (!out.unresolved.has(ref.spec)) out.unresolved.set(ref.spec, file); continue; }
      if (!out.modules.has(target)) { out.modules.set(target, file); queue.push(target); }
    }
  }
  return out;
}

/** Calls the Workers runtime rejects (or answers wrongly) during module evaluation; same list as source-scan.test.ts. */
export const MODULE_SCOPE_CALLS: readonly { re: RegExp; what: string }[] = [
  { re: /(?<![\w$])crypto\s*\.\s*(?:getRandomValues|randomUUID)\s*\(/g, what: 'random values' },
  { re: /(?<![\w$])crypto\s*\.\s*subtle\s*\.\s*\w+\s*\(/g, what: 'crypto.subtle' },
  { re: /(?<![\w$.])(?:randomToken|newNonce|newCorrelationId|createRequestScope|timingSafeEqualStr|sha256Hex|newMessageId|credentialFingerprint)\s*\(/g, what: 'a random/crypto helper' },
  { re: /(?<![\w$.])(?:setTimeout|setInterval|queueMicrotask)\s*\(|(?<![\w$])(?:AbortSignal\s*\.\s*timeout|scheduler\s*\.\s*wait)\s*\(/g, what: 'a timer' },
  { re: /(?<![\w$])(?:Date\s*\.\s*now|performance\s*\.\s*now)\s*\(|(?<![\w$])new\s+Date\s*\(\s*\)/g, what: 'a clock (frozen at module load)' },
];

/** The module-scope rule (random, crypto, timer or clock calls evaluated at module load), as in source-scan.test.ts. */
export function moduleScopeViolations(file: string, src: string): Violation[] {
  const { code } = stripSource(src);
  const ranges = deferredRanges(code);
  const deferred = (i: number): boolean => ranges.some(([a, b]) => i >= a && i < b);
  const v: Violation[] = [];
  for (const { re, what } of MODULE_SCOPE_CALLS) {
    for (const m of code.matchAll(re)) {
      const at = m.index ?? 0;
      if (deferred(at)) continue;
      const paren = at + m[0].length - 1;
      if (/\bfunction\s*\*?\s*$/.test(code.slice(Math.max(0, at - 20), at))) continue;
      if (code[paren] === '(' && ranges.some(([a]) => a === paren)) continue;
      v.push({ file, line: lineOf(code, at), rule: `module-scope ${what}` });
    }
  }
  return v;
}

// ---------------------------------------------------------------------------------------------
// Added after the two independent reviews of P4b (static-rule hardening). Additive: nothing above changed.
//  - unicodeEscapeOffsets: a backslash-u left in LEXED code is an identifier escape (`fetch` IS `fetch` at runtime
//    and typechecks), because the lexer blanks the contents of strings, templates, regex literals and comments;
//  - lexerTripwires: the spellings after which the lexer wrongly reads a division as the start of a regex literal and so
//    blanks real code up to the next slash, hiding it from every rule;
//  - topLevelArgs / enclosingOpen: bracket helpers for rules that look at call arguments and destructuring patterns;
//  - decodeEscapes: the value of a string literal's text, for rules that compare string contents to names.

declare global {
  interface ImportMeta {
    /** The same glob with `exhaustive`: dotfiles and dot-directories are listed too (the plain form skips them). */
    glob(pattern: string, options: { query: '?raw'; import: 'default'; eager: true; exhaustive: true }): Record<string, string>;
  }
}

/** Offsets of every `\u` in lexed code (`code` of stripSource): an identifier escape, in either `\uXXXX` or `\u{…}` form. */
export function unicodeEscapeOffsets(code: string): number[] {
  return [...code.matchAll(/\\u/g)].map((m) => m.index ?? 0);
}

const REGEX_KEYWORD_PROPERTIES = 'return|typeof|case|do|else|in|of|new|delete|void|throw|instanceof|yield|await';

/**
 * Spellings after which stripSource reads a `/` as the start of a regex literal although it is a division (a postfix
 * `++`/`--`, a non-null assertion `x!`, a property named like a keyword, a variable called `of`). The lexer then blanks
 * everything up to the next `/` on the line, so `a++ / 2; fetch(u); a++ / 2;` hides the call from every rule. Each hit
 * is a violation: rewrite the division (`(a++) / 2`).
 */
export function lexerTripwires(code: string): { at: number; what: string }[] {
  const out: { at: number; what: string }[] = [];
  const add = (re: RegExp, what: string): void => { for (const m of code.matchAll(re)) out.push({ at: m.index ?? 0, what }); };
  add(/(?:\+\+|--)\s*\//g, 'a division after a postfix ++/--');
  add(/[\w$)\]]\s*!\s*\/(?!=)/g, 'a division after a non-null assertion');
  add(new RegExp(`\\.\\s*(?:${REGEX_KEYWORD_PROPERTIES})\\s*\\/`, 'g'), 'a division after a property named like a keyword');
  add(/(?<![\w$.])of\s*\//g, 'a division after a variable called of');
  return out.sort((a, b) => a.at - b.at);
}

/** Index of the innermost bracket that encloses offset `at` in lexed `code` (it opens before `at` and closes after it), or -1. */
export function enclosingOpen(code: string, at: number): number {
  let depth = 0;
  for (let i = at - 1; i >= 0; i--) {
    const c = code[i]!;
    if (c === ')' || c === ']' || c === '}') depth++;
    else if (c === '(' || c === '[' || c === '{') { if (depth === 0) return i; depth--; }
  }
  return -1;
}

/** The top-level arguments (trimmed text, in order) of the call whose `(` is at `open` in lexed `code`; [] when it never closes or is empty. */
export function topLevelArgs(code: string, open: number): string[] {
  const close = matchingBracket(code, open);
  if (close < 0) return [];
  const args: string[] = [];
  let depth = 0;
  let start = open + 1;
  for (let i = open + 1; i < close; i++) {
    const c = code[i]!;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (c === ',' && depth === 0) { args.push(code.slice(start, i).trim()); start = i + 1; }
  }
  const last = code.slice(start, close).trim();
  if (last !== '' || args.length > 0) args.push(last);
  return args;
}

/** `\uXXXX`, `\u{…}` and `\xXX` escapes replaced by the characters they denote (what a string literal's text means at runtime). */
export function decodeEscapes(text: string): string {
  return text
    .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (_m, h: string) => { const n = parseInt(h, 16); return n <= 0x10ffff ? String.fromCodePoint(n) : ''; })
    .replace(/\\u([0-9a-fA-F]{4})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
}
