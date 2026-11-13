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
  { re: /(?<![\w$.])(?:randomToken|newNonce|newCorrelationId|createRequestScope|timingSafeEqualStr|sha256Hex|newMessageId|secretFingerprint)\s*\(/g, what: 'a random/crypto helper' },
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

/**
 * `\uXXXX`, `\u{…}` and `\xXX` escapes replaced by the characters they denote (what a string literal's text means at
 * runtime), and a backslash followed by a line terminator (LF, CR, CRLF, U+2028, U+2029: a line continuation) removed, so
 * a name split across lines inside a string literal reads as the name. An escaped backslash (two backslashes) is skipped
 * as a pair, so a backslash that is then followed by a real newline is not joined.
 *
 * In a RAW template (`String.raw` or any tagged template's raw strings) a backslash and line break SURVIVE at run time,
 * so stripping them can join a name to the text beside it and hide it (`String.raw` with `x`, backslash, newline, then
 * the name). `keepContinuations: true` gives the decoding without that step (the `\u`/`\x` decoding only, as before the
 * continuation step was added); a rule that must not be evaded scans both decodings and flags a hit in either.
 */
export function decodeEscapes(text: string, o: { keepContinuations?: boolean } = {}): string {
  return (o.keepContinuations === true ? text : text.replace(/\\\\|\\(?:\r\n|[\n\r\u2028\u2029])/g, (m: string) => (m === '\\\\' ? m : '')))
    .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (_m, h: string) => { const n = parseInt(h, 16); return n <= 0x10ffff ? String.fromCodePoint(n) : ''; })
    .replace(/\\u([0-9a-fA-F]{4})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
}

// ---------------------------------------------------------------------------------------------
// The connector rules' checkers (C0–C9, the C1 import-target and file-kind checks, the cloudflare:* ban) and their pinned
// tables. MOVED here unchanged from test/security/connector-rules.test.ts in P4c (W6a) so that other tests can import
// them without importing a test file (which would register that file's suites a second time). The rules' prose, their
// precision self-checks and the pinned connector-safe protocol list stay in connector-rules.test.ts.

// ---------------------------------------------------------------------------------------------
// Pinned data

export const CONNECTOR_DIR = 'src/connectors/';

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
export const BASE_CORE: ReadonlySet<string> = new Set(['address', 'content', 'crypto', 'errors', 'etag', 'limits', 'retry', 'transport'].map((m) => `src/core/${m}.ts`));
/**
 * The packages allowed in a safe closure: the three P4a protocol packages plus `html-to-text`, which src/core/content.ts
 * (a base module that the mime, mailrest, vcard and ical code value-imports) imports. Without it nothing that sanitizes
 * text would be safe.
 */
export const BASE_PACKAGES: ReadonlySet<string> = new Set(['fast-xml-parser', 'html-to-text', 'ical.js', 'postal-mime']);

export const BANNED_IDENTIFIERS = [
  'fetch', 'connect', 'XMLHttpRequest', 'WebSocket', 'env', 'process', 'globalThis', 'self', 'caches', 'navigator', 'scheduler',
  'WebAssembly', 'Function', 'eval', 'Reflect', 'Proxy', 'importScripts', 'global',
] as const;
const PROTOTYPE_NAMES = ['getPrototypeOf', 'setPrototypeOf', 'defineProperty', 'defineProperties', 'getOwnPropertyDescriptor', 'getOwnPropertyDescriptors'] as const;
export const CLOUDFLARE_BAN_DIRS = ['src/connectors/', 'src/gateway/', 'src/categories/'] as const;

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

export const SAFE_PROTOCOLS: ReadonlySet<string> = new Set(connectorSafeProtocols(SRC_FILES));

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
