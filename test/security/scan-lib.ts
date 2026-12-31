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
export const BASE_CORE: ReadonlySet<string> = new Set([
  // 'intrinsics' (D6a): it has no imports of its own, and connector-safe protocol code (imap/local-id) must be able to use the captured built-ins.
  // 'provider-endpoints' (S5a, supervisor sign-off 2026-12-31): the DAV client asks it which hosts an account's login admits. It is
  // pure (types, frozen iCloud constants, host rules; no I/O, env or secrets; its one import is core/crypto), and connector-rules.test.ts
  // pins that. Being here lets a safe protocol module load it; a connector still may not import it.
  'address', 'body-text', 'content', 'crypto', 'errors', 'etag', 'intrinsics', 'limits', 'link-render', 'list-unsubscribe', 'provider-endpoints', 'retry',
  'transport',
].map((m) => `src/core/${m}.ts`));
/**
 * The packages allowed in a safe closure: the three P4a protocol packages plus `html-to-text`, which src/core/content.ts
 * (a base module that the mime, mailrest, vcard and ical code value-imports) imports. Without it nothing that sanitizes
 * text would be safe.
 */
export const BASE_PACKAGES: ReadonlySet<string> = new Set(['fast-xml-parser', 'html-to-text', 'ical.js', 'postal-mime']);

export const BANNED_IDENTIFIERS = [
  'fetch', 'connect', 'XMLHttpRequest', 'WebSocket', 'env', 'process', 'globalThis', 'self', 'caches', 'navigator', 'scheduler',
  'WebAssembly', 'Function', 'eval', 'Reflect', 'Proxy', 'importScripts', 'global',
  // The platform's crypto object: the core's sign-in and token code relies on it (its random source for session tokens
  // and nonces, its signing function under the constant-time comparison, its digest for ids and idempotency keys), and a
  // connector has no use for it (Message-IDs and random parts come from the core and the protocol modules).
  'crypto',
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

/**
 * C1's table of the modules outside src/connectors/ and src/protocols/ that a connector may VALUE-import (D4c-mail-1:
 * until then `src/core/errors` was on it too). Together with SAFE_PROTOCOLS this is everything a connector shares
 * with the core by import; test/security/connector-exports.test.ts walks exactly that set (connectorValueImportable).
 */
export const CONNECTOR_VALUE_MODULES: ReadonlySet<string> = new Set(['src/gateway/kit']);
/** C1's table of the modules a connector may import with `import type` only (the import is erased; nothing is shared). */
export const CONNECTOR_TYPE_ONLY_MODULES: ReadonlySet<string> = new Set(['src/core/errors']);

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
  // D4c-mail-1: src/core/errors is TYPE-ONLY for connectors (its message table is only shallowly frozen and core
  // code reads its inner records); a connector takes BridgeError from the kit, which re-exports it.
  if (CONNECTOR_TYPE_ONLY_MODULES.has(r)) return typeOnly ? null : `C1 import of ${r.replace(/^src\//, '')} must be \`import type\` (connectors take BridgeError from gateway/kit, which re-exports it)`;
  if (CONNECTOR_VALUE_MODULES.has(r)) return null;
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
// Added in D4c-mail-1 "realm" (plan §2.9 item 1): connector rules C10–C13. Additive; the only change above is C1's
// import table (CONNECTOR_VALUE_MODULES / CONNECTOR_TYPE_ONLY_MODULES: a connector may no longer value-import
// src/core/errors). The rules' prose, their must-flag / must-not-flag self-checks and the realistic sample connector are in
// test/security/connector-rules.test.ts.
//
// WHY. Connector modules share one JavaScript realm with the gateway core. C0–C9 keep a connector from NAMING the global
// object, reflection, prototypes or computed keys, but not from WRITING to what it can name: a free global (`TextDecoder`,
// `JSON.parse`, `Number.isInteger`, `decodeURIComponent`, `URL`, `WeakMap`, `Error.prepareStackTrace`, …), an import
// binding (zod's `z`, a kit or protocol export) or a value the core handed it (a handle, a handle's result). C10–C13 are a
// LINT against careless or good-faith mistakes and obvious abuse, not a sandbox (GATEWAY-DESIGN §6.9): the runtime side is
// the captured built-ins (src/core/intrinsics.ts), the frozen exports (connector-exports.test.ts) and the observe-only
// tamper check.
//
// HOW. On lexed code (comments blanked; string, template and regex contents blanked and read back only where a rule says
// so, decoded both with and without line continuations; `\u` escapes in identifiers decoded, which C9 also flags), the file
// is tokenized and its BINDINGS are found with their lexical scope: imports; `const` / `let` / `var` (plain and
// destructured, `for … of / in` heads included); `function`, `class` and `enum` declarations; parameters (functions,
// methods, arrows, `catch`). An identifier resolves to the innermost binding whose scope holds it; no binding means a
// GLOBAL. A binding is FRESH when it holds a value this file created: its initializer (and every later re-assignment) is
// an object or array literal, a literal, a function or class expression, `new` of a plain container (FRESH_CONSTRUCTORS) or
// of a class declared in the file, a call of a function declared in the file whose every `return` is fresh, a call of a
// FRESH_GLOBAL_FUNCTIONS / FRESH_STATIC_CALLS entry (`String(x)`, `Object.keys(o)`, `Array.from(x)`, `JSON.parse(s)`, …),
// a FRESH_RESULT_METHODS call on anything (`.map(`, `.filter(`, `.slice(`, `.split(`, …: they return a new array or a
// primitive), an operator expression with a primitive result, another fresh binding, or something read off a fresh value
// that holds only fresh values. Everything else is SHARED: imports, parameters, `catch` values, loop variables,
// destructured names, and locals initialized (or re-assigned) from any other expression — a handle's result above all
// (`const view = await s.folders()` is shared: it is the core's object).
//
// CONTAINER TRACKING (D4c-mail-1 fix pass; the full statement is at the code, "container tracking"). A fresh value is
// fresh only as deep as what was put into it: a local that holds, or may hold, a shared value (a literal with a shared
// member, element or spread; a later `box.c = s`, `out.push(s)`, `m.set(k, s)`, `s2.add(s)`, `Object.assign(box, src)`;
// a class field; a copy of a shared array, whose elements are the original's) stays writable itself (`box.k = 1`,
// `out.push(x)`), but what is read off it is shared, so a write, delete, update, mutating call, freeze or assign THROUGH
// one of its members is flagged (`box.c.x = 1`, `out[0].flag = true`, `m.get(k).push(x)`, `Object.freeze(box.s)`). Stores
// follow aliases, values read off a node, nodes placed in other nodes and functions of the file that return them; a Map
// keeps its keys one level below its values (a map keyed by shared strings still hands out its own fresh values); a
// built-in prototype member read off a fresh value (`out.push`, `m.get`, `f.call`) is shared.
//
// WHAT NONE OF THEM CAN SEE (stated once here; each rule repeats what applies to it; pinned in connector-rules.test.ts):
//  - a value handed to a function of ANOTHER module, which may store a shared value into it (`stash(box); box.c.x = 1`);
//    the other direction is seen: anything an imported function returns is shared;
//  - a METHOD_RESULTS name on an object whose method of that name is not the built-in one (a library or local object with
//    its own `.slice` that returns a shared value);
//  - `this` inside a class body is trusted to be the instance (`inst.method.call(shared)` is caught only because C11 flags
//    `.call/.apply/.bind` with a non-fresh first argument);
//  - an inherited built-in member read BEFORE the file stores an own member of the same name (own keys are not ordered);
//  - values built at run time: a property name assembled from strings is refused by C5 (computed keys), but C10 / C11
//    cannot know the name, nor a method or property reached through such a name inside an allowed library;
//  - code the lexer hides (C9 flags the spellings that make it), and generic-call or type-parameter-default spellings the
//    small parser does not model (a misread there flags more, never less, except where a `<…>(` is read as a comparison).

/** One token of lexed connector code. */
export interface Tok {
  /** An identifier: its name, `\u` escapes decoded. A string: its RAW text (see literalValues). Otherwise the source text. */
  v: string;
  /** id, number, string, template open / close backtick, punctuator. */
  k: 'id' | 'num' | 'str' | 'tplo' | 'tplc' | 'p';
  at: number;
  /** A line terminator comes between the previous token and this one (for automatic semicolon insertion). */
  nl: boolean;
}

const PUNCTUATORS = ['>>>=', '...', '===', '!==', '**=', '<<=', '>>=', '>>>', '&&=', '||=', '??=', '=>', '==', '!=', '<=', '>=', '&&', '||', '??', '?.', '++', '--',
  '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '**', '<<', '>>'];
const IDENT_RE = /(?:[\p{ID_Start}$_#]|\\u(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]+\}))(?:[\p{ID_Continue}$\u200c\u200d]|\\u(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]+\}))*/uy;
const NUMBER_RE = /(?:0[xXbBoO][\da-fA-F_]+n?|(?:\d[\d_]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?\d[\d_]*)?n?)/y;
const LINE_TERMINATOR = /[\n\r\u2028\u2029]/;

/** The tokens of lexed source (`code` of stripSource; string values are read from `noComments` at the same offsets). */
export function tokenize(s: Stripped): Tok[] {
  const { code, noComments } = s;
  const out: Tok[] = [];
  let i = 0;
  let nl = false;
  let depth = 0;
  const tpl: number[] = [];
  const push = (v: string, k: Tok['k'], at: number): void => { out.push({ v, k, at, nl }); nl = false; };
  const tplText = (): void => {
    let j = i;
    while (j < code.length && code[j] !== '`' && !(code[j] === '$' && code[j + 1] === '{')) { if (LINE_TERMINATOR.test(code[j]!)) nl = true; j++; }
    if (j >= code.length) { i = j; return; }
    if (code[j] === '`') { push('`', 'tplc', j); i = j + 1; return; }
    push('${', 'p', j);
    tpl.push(depth);
    depth++;
    i = j + 2;
  };
  while (i < code.length) {
    const c = code[i]!;
    if (/\s/.test(c)) { if (LINE_TERMINATOR.test(c)) nl = true; i++; continue; }
    if (c === '`') { push('`', 'tplo', i); i++; tplText(); continue; }
    if (c === "'" || c === '"') {
      let j = code.indexOf(c, i + 1);
      if (j < 0) j = code.length;
      push(noComments.slice(i + 1, j), 'str', i);
      i = j + 1;
      continue;
    }
    if (c === '}' && tpl.length > 0 && tpl[tpl.length - 1] === depth - 1) { depth--; tpl.pop(); push('}', 'p', i); i++; tplText(); continue; }
    IDENT_RE.lastIndex = i;
    const id = /[\d.]/.test(c) ? null : IDENT_RE.exec(code);
    if (id !== null) { push(decodeEscapes(id[0], { keepContinuations: true }), 'id', i); i += id[0].length; continue; }
    if (/\d/.test(c) || (c === '.' && /\d/.test(code[i + 1] ?? ''))) {
      NUMBER_RE.lastIndex = i;
      const m = NUMBER_RE.exec(code);
      const len = m === null ? 1 : m[0].length;
      push(code.slice(i, i + len), 'num', i);
      i += len;
      continue;
    }
    let v = PUNCTUATORS.find((x) => code.startsWith(x, i)) ?? c;
    if (v === '?.' && /\d/.test(code[i + 2] ?? '')) v = '?';
    if (v === '{') depth++;
    else if (v === '}') depth--;
    push(v, 'p', i);
    i += v.length;
  }
  return out;
}

/**
 * The value(s) a string literal's raw text denotes, decoded the two ways the hazards require: with line continuations
 * removed and with them kept (decodeEscapes), and with identity escapes (`\S` is `S`) resolved in both.
 */
export function literalValues(raw: string): string[] {
  const identity = (t: string): string => t.replace(/\\\\|\\([^bfnrtv0-9xu\n\r\u2028\u2029])/g, (m: string, ch: string | undefined) => (m === '\\\\' ? '\\' : ch ?? ''));
  return [...new Set([identity(decodeEscapes(raw)), identity(decodeEscapes(raw, { keepContinuations: true }))])];
}

// ---------------------------------------------------------------------------------------------
// The pinned vocabularies of C10–C13

/** C11: a call of one of these method names mutates its receiver (the array, map / set, regex and date mutators). */
export const MUTATING_METHODS: ReadonlySet<string> = new Set([
  'push', 'pop', 'shift', 'unshift', 'splice', 'sort', 'reverse', 'fill', 'copyWithin', 'set', 'add', 'delete', 'clear', 'compile',
  'setTime', 'setFullYear', 'setMonth', 'setDate', 'setHours', 'setMinutes', 'setSeconds', 'setMilliseconds', 'setYear',
  'setUTCFullYear', 'setUTCMonth', 'setUTCDate', 'setUTCHours', 'setUTCMinutes', 'setUTCSeconds', 'setUTCMilliseconds',
  // zod: `schema.register(registry, meta)` stores into the registry (`registry.add` and `.clear`, above, change it directly)
  'register',
]);
/** C11: these functions change (or, for assign, write into) their FIRST argument. */
export const FREEZE_LIKE: ReadonlySet<string> = new Set(['freeze', 'seal', 'preventExtensions', 'assign']);
/** C11: these rebind `this` to their first argument. */
export const THIS_BINDERS: ReadonlySet<string> = new Set(['call', 'apply', 'bind']);
/**
 * C11: handle methods whose names are on MUTATING_METHODS but which are core operations, not writes into a shared object,
 * written as `<receiver>.<via>.<method>(` (the contract's CacheHandle.delete, reached as `h.cache.delete(key)`). Tied to
 * src/gateway/contract.ts by a test.
 */
export const HANDLE_METHOD_EXEMPTIONS: readonly { readonly via: string; readonly method: string }[] = [{ via: 'cache', method: 'delete' }];
/** Constructors whose `new` makes a fresh, plain value. */
export const FRESH_CONSTRUCTORS: ReadonlySet<string> = new Set([
  'Map', 'Set', 'WeakMap', 'WeakSet', 'Array', 'Object', 'Date', 'RegExp', 'URLSearchParams', 'ArrayBuffer', 'DataView', 'TextEncoder', 'TextDecoder',
  'Uint8Array', 'Uint8ClampedArray', 'Int8Array', 'Uint16Array', 'Int16Array', 'Uint32Array', 'Int32Array', 'Float32Array', 'Float64Array', 'BigInt64Array', 'BigUint64Array',
  'Error', 'TypeError', 'RangeError',
]);
/** Global functions whose call returns a new value or a primitive (never their argument object). */
export const FRESH_GLOBAL_FUNCTIONS: ReadonlySet<string> = new Set([
  'String', 'Number', 'Boolean', 'BigInt', 'Symbol', 'Array', 'Date', 'parseInt', 'parseFloat', 'isNaN', 'isFinite', 'encodeURIComponent', 'decodeURIComponent',
  'encodeURI', 'decodeURI', 'structuredClone', 'atob', 'btoa',
]);
/** Static calls on globals that return a new value or a primitive (NOT Object.freeze / assign / …, which return their argument). */
export const FRESH_STATIC_CALLS: ReadonlySet<string> = new Set([
  'Object.keys', 'Object.values', 'Object.entries', 'Object.fromEntries', 'Object.getOwnPropertyNames', 'Object.is', 'Object.hasOwn', 'Object.isFrozen',
  'Object.isSealed', 'Object.isExtensible', 'Object.create', 'Array.from', 'Array.of', 'Array.isArray', 'JSON.parse', 'JSON.stringify',
  'Number.isInteger', 'Number.isSafeInteger', 'Number.isFinite', 'Number.isNaN', 'Number.parseInt', 'Number.parseFloat', 'String.fromCharCode', 'String.fromCodePoint',
  'String.raw', 'Date.now', 'Date.parse', 'Date.UTC', 'Promise.all', 'Promise.allSettled', 'Math.max', 'Math.min', 'Math.floor', 'Math.ceil', 'Math.round',
  'Math.abs', 'Math.trunc', 'Math.sign', 'Math.pow', 'Math.sqrt', 'Math.log', 'Math.log2', 'Math.log10', 'Math.random',
]);
/**
 * What a call of a method of this name returns, read as the built-in method of that name (a library object whose method
 * of the same name returns something else is a stated blind spot):
 *  - primitive: a string, number, boolean or an array of strings: fresh all the way down;
 *  - copy: a NEW array or iterator whose elements are the receiver's (and, for concat / with / toSpliced, the
 *    arguments'): the copy is fresh, its elements are as shared as the receiver's (`[...xs].sort()` is fine,
 *    `xs.slice()[0].x = 1` writes into an element of xs);
 *  - flat / map / flatMap: a new array of the receiver's nested elements (`keys` too: a Map's keys sit one level below
 *    its values, see the container tracking) / of the callback's results;
 *  - parse: a schema's parse result, which may BE its argument (zod passes unknown values through);
 *  - receiver: the receiver itself (`sort`, `reverse`, `fill`, `copyWithin`, `valueOf`, `Map#set`, `Set#add`);
 *  - element: one of the receiver's elements (`get`, `at`, `find`, `findLast`, `pop`, `shift`, an iterator's `next`);
 *  - call / bind: the called function's result / the function itself.
 * A method not on this table returns, as far as the scan knows, anything reachable from its receiver: fresh only when the
 * receiver is fresh all the way down.
 */
export const METHOD_RESULTS: ReadonlyMap<string, 'primitive' | 'copy' | 'flat' | 'map' | 'flatMap' | 'parse' | 'receiver' | 'element' | 'call' | 'bind'> = new Map([
  ...(['split', 'join', 'toString', 'toLowerCase', 'toUpperCase', 'toLocaleLowerCase', 'toLocaleUpperCase', 'trim', 'trimStart', 'trimEnd', 'replace',
    'replaceAll', 'padStart', 'padEnd', 'repeat', 'substring', 'substr', 'charAt', 'charCodeAt', 'codePointAt', 'normalize', 'toFixed', 'toISOString',
    'toUTCString', 'match', 'matchAll', 'exec', 'encode', 'decode', 'indexOf', 'lastIndexOf', 'includes', 'startsWith', 'endsWith', 'some', 'every',
    'findIndex', 'findLastIndex', 'has', 'test', 'localeCompare', 'getTime'] as const).map((m) => [m, 'primitive'] as const),
  ...(['slice', 'filter', 'concat', 'toSorted', 'toReversed', 'toSpliced', 'with', 'values', 'entries'] as const).map((m) => [m, 'copy'] as const),
  ['flat', 'flat'], ['keys', 'flat'], ['map', 'map'], ['flatMap', 'flatMap'], ['parse', 'parse'], ['safeParse', 'parse'],
  ...(['valueOf', 'sort', 'reverse', 'fill', 'copyWithin', 'set', 'add'] as const).map((m) => [m, 'receiver'] as const),
  ...(['get', 'at', 'find', 'findLast', 'pop', 'shift', 'next'] as const).map((m) => [m, 'element'] as const),
  ['call', 'call'], ['apply', 'call'], ['bind', 'bind'],
]);
/** Method names whose call returns a new array or a primitive (the copy-making and primitive entries of METHOD_RESULTS). */
export const FRESH_RESULT_METHODS: ReadonlySet<string> = new Set([...METHOD_RESULTS].filter(([, k]) => k !== 'receiver' && k !== 'element' && k !== 'call' && k !== 'bind').map(([m]) => m));
/** Container tracking: a call of one of these stores its arguments into the receiver (`splice` from its third, `fill` its first). */
export const STORING_METHODS: ReadonlySet<string> = new Set(['push', 'unshift', 'splice', 'set', 'add', 'fill', 'register']);
/**
 * Container tracking: member names that the built-in prototypes hold as an object, a function or an accessor (read from
 * the runtime's own prototypes, `constructor` excluded: C4 refuses it). Reading one off a fresh value that does not hold
 * it as an own key reaches the shared built-in (`out.push`, `o.toString`, `m.get`, `f.call`), so the result is shared:
 * `out.push.x = 1` writes into Array.prototype.push.
 */
export const INHERITED_NAMES: ReadonlySet<string> = (() => {
  const out = new Set<string>();
  const protos: unknown[] = [
    Object.prototype, Array.prototype, Function.prototype, String.prototype, Number.prototype, Boolean.prototype, Symbol.prototype, BigInt.prototype,
    Map.prototype, Set.prototype, WeakMap.prototype, WeakSet.prototype, RegExp.prototype, Date.prototype, Promise.prototype, Error.prototype,
    ArrayBuffer.prototype, DataView.prototype, Uint8Array.prototype, Object.getPrototypeOf(Uint8Array.prototype), URLSearchParams.prototype,
    TextEncoder.prototype, TextDecoder.prototype, Object.getPrototypeOf([][Symbol.iterator]()), Object.getPrototypeOf(Object.getPrototypeOf([][Symbol.iterator]())),
  ];
  for (const p of protos) {
    if (p === null || typeof p !== 'object') continue;
    for (const name of Object.getOwnPropertyNames(p)) {
      if (name === 'constructor') continue;
      const desc = Object.getOwnPropertyDescriptor(p, name);
      if (desc === undefined) continue;
      if (desc.get !== undefined || typeof desc.value === 'function' || (typeof desc.value === 'object' && desc.value !== null)) out.add(name);
    }
  }
  return out;
})();
/** C13: names whose only use is global configuration (zod's global config and registry, the V8 error-stack hooks). */
export const GLOBAL_CONFIG_NAMES: readonly string[] = ['globalConfig', 'globalRegistry', 'setErrorMap', 'prepareStackTrace', 'stackTraceLimit', 'captureStackTrace'];
/** C12: the untrusted-text names (src/core/content.ts: the `untrusted` constructor and the `UntrustedText` type). */
export const UNTRUSTED_TEXT_NAMES: readonly string[] = ['untrusted', 'UntrustedText'];
/** C12: modules that build untrusted text (categories use them; a connector never imports them, type-only included). */
export const UNTRUSTED_TEXT_MODULES: readonly string[] = ['src/core/content', 'src/gateway/category-kit'];

const ASSIGN_OPS: ReadonlySet<string> = new Set(['=', '+=', '-=', '*=', '/=', '%=', '**=', '<<=', '>>=', '>>>=', '&=', '|=', '^=', '&&=', '||=', '??=']);
const LOGICAL_ASSIGN: ReadonlySet<string> = new Set(['&&=', '||=', '??=']);
const BINARY_OPS: ReadonlySet<string> = new Set(['+', '-', '*', '/', '%', '**', '==', '!=', '===', '!==', '<', '>', '<=', '>=', '&', '|', '^', '<<', '>>', '>>>']);
const LITERAL_WORDS: ReadonlySet<string> = new Set(['true', 'false', 'null', 'undefined', 'NaN', 'Infinity']);
/** Words after which `(`, `[` or `.` do not continue an expression. */
const NOT_EXPRESSION_END: ReadonlySet<string> = new Set([...NOT_AN_ACCESS_WORDS, 'if', 'while', 'for', 'switch', 'catch', 'with', 'function', 'class', 'enum', 'interface', 'extends', 'implements', 'from']);
const STATEMENT_WORDS: ReadonlySet<string> = new Set(['const', 'let', 'var', 'function', 'class', 'export', 'import', 'return', 'if', 'for', 'while', 'do', 'switch', 'try', 'throw', 'break', 'continue', 'interface', 'type', 'enum', 'declare']);
const CONTINUING_WORDS: ReadonlySet<string> = new Set(['as', 'satisfies', 'instanceof', 'in', 'of']);
const MODIFIERS: ReadonlySet<string> = new Set(['public', 'private', 'protected', 'readonly', 'override', 'static', 'abstract', 'declare']);

type BindingKind = 'import' | 'param' | 'catch' | 'loop' | 'pattern' | 'init' | 'noinit' | 'function' | 'class' | 'enum';
interface Binding {
  name: string; kind: BindingKind; a: number; b: number; at: number;
  /** The initializer (token range) of an `init` binding. */
  init?: readonly [number, number];
  /** An import: the module specifier and the imported name ('*' for a namespace, 'default'). */
  spec?: string; imported?: string;
  /** A function declared in this file (declaration or a const bound to a function expression): its return expressions. */
  fn?: Fn;
  /** For C13: the initializer range a destructured or plain binding was taken from. */
  from?: readonly [number, number];
  /** A destructured binding: the property key it was taken under (`const { assign: put } = Object` → 'assign'). */
  key?: string;
}
interface Fn { open: number; close: number; body?: readonly [number, number]; expr?: readonly [number, number] }
interface Target { s: number; e: number; key?: string }
interface Write { s: number; e: number; op: string; rhs: readonly [number, number] | 'primitive' | null; at: number }
type Root = { kind: 'id'; name: string; at: number } | { kind: 'new'; name: string; at: number } | { kind: 'group'; open: number; close: number } | { kind: 'lit'; at: number };
interface Step { kind: 'member' | 'index' | 'call'; names: string[]; at: number; open?: number }
interface Chain { root: Root; steps: Step[]; ok: boolean }

/**
 * The analysis C10–C17 share: tokens, bracket structure, bindings with scopes, and the fresh / shared classification.
 * `moduleShared` (C14 only; off for C10–C13, whose results it leaves unchanged): every module-scope binding that is not an
 * import (a function declaration, a const, an enum) is read as SHARED, while a direct call of such a function still has
 * its function's result, so the C10/C11 checkers then report every write through module-scope state.
 */
function analyzeRealm(src: string, moduleShared = false) {
  const s = stripSource(src);
  const toks = tokenize(s);
  const n = toks.length;
  const T = (i: number): Tok | undefined => (i >= 0 && i < n ? toks[i] : undefined);
  const isP = (i: number, v: string): boolean => { const t = T(i); return t !== undefined && t.k === 'p' && t.v === v; };
  const isW = (i: number, v: string): boolean => { const t = T(i); return t !== undefined && t.k === 'id' && t.v === v; };

  // Brackets.
  const match = new Array<number>(n).fill(-1);
  const parent = new Array<number>(n).fill(-1);
  {
    const stack: number[] = [];
    const opens = (t: Tok): boolean => t.k === 'tplo' || (t.k === 'p' && (t.v === '(' || t.v === '[' || t.v === '{' || t.v === '${'));
    const closes = (t: Tok): string | null => (t.k === 'tplc' ? 'tplo' : t.k === 'p' && t.v === ')' ? '(' : t.k === 'p' && t.v === ']' ? '[' : t.k === 'p' && t.v === '}' ? '{' : null);
    toks.forEach((t, i) => {
      parent[i] = stack.length > 0 ? stack[stack.length - 1]! : -1;
      if (opens(t)) { stack.push(i); return; }
      const want = closes(t);
      if (want === null) return;
      for (let d = stack.length - 1; d >= 0; d--) {
        const o = stack[d]!;
        const ot = toks[o]!;
        const kind = ot.k === 'tplo' ? 'tplo' : ot.v === '${' ? '{' : ot.v;
        if (kind !== want) continue;
        stack.length = d;
        match[o] = i;
        match[i] = o;
        parent[i] = parent[o]!;
        return;
      }
    });
  }
  const isOpen = (i: number): boolean => { const t = T(i); return t !== undefined && match[i]! > i && (t.k === 'tplo' || t.k === 'p'); };
  const isClose = (i: number): boolean => { const t = T(i); return t !== undefined && match[i]! >= 0 && match[i]! < i; };
  const isExprEnd = (i: number): boolean => {
    const t = T(i);
    if (t === undefined) return false;
    // A member name is an expression end whatever it is called (`.set`, `.delete`, `.of`).
    if (t.k === 'id') return !NOT_EXPRESSION_END.has(t.v) || t.v === 'this' || t.v === 'super' || isP(i - 1, '.') || isP(i - 1, '?.');
    if (t.k === 'num' || t.k === 'str' || t.k === 'tplc') return true;
    return t.k === 'p' && (t.v === ')' || t.v === ']');
  };

  /** The index closing generic arguments that open at `i` (`<`), or -1. */
  const angleClose = (i: number): number => {
    let d = 0;
    for (let j = i; j < n && j < i + 400; j++) {
      const t = toks[j]!;
      if (t.k !== 'p') continue;
      if (isOpen(j)) { j = match[j]!; continue; }
      if (t.v === '<') d++;
      else if (t.v === '>') d--;
      else if (t.v === '>>') d -= 2;
      else if (t.v === '>>>') d -= 3;
      else if ([';', '=', '&&', '||', '??', '?', ':', '}', ')', ']', '+', '-', '*', '/', '!', '==', '===', '!=', '!=='].includes(t.v)) return -1;
      if (d <= 0) return d === 0 || j > i ? j : -1;
    }
    return -1;
  };
  /** Indexes of [s, e] at the top level (brackets and generic call arguments jumped; the open token itself is yielded). */
  const top = (s0: number, e: number): number[] => {
    const out: number[] = [];
    for (let j = s0; j <= e; j++) {
      out.push(j);
      if (isOpen(j)) { j = match[j]!; continue; }
      if (isP(j, '<') && j > s0 && T(j - 1)?.k === 'id') {
        const g = angleClose(j);
        if (g > j && g <= e && (isP(g + 1, '(') || T(g + 1)?.k === 'tplo')) j = g;
      }
    }
    return out;
  };
  const splitTop = (s0: number, e: number): [number, number][] => {
    const out: [number, number][] = [];
    let a = s0;
    for (const j of top(s0, e)) if (isP(j, ',')) { out.push([a, j - 1]); a = j + 1; }
    if (a <= e || out.length > 0) out.push([a, e]);
    return out;
  };
  const findTop = (s0: number, e: number, v: string): number => top(s0, e).find((j) => isP(j, v)) ?? -1;

  /** The last index of the expression that starts at `s0` (it stops at `;`, a top-level `,` when `comma`, an unmatched close, or an automatic semicolon). */
  const exprEnd = (s0: number, comma = true): number => {
    let last = s0 - 1;
    for (let j = s0; j < n;) {
      const t = toks[j]!;
      if (t.k === 'p' && (t.v === ';' || (comma && t.v === ','))) break;
      if (isClose(j)) break;
      if (j > s0 && t.nl && isExprEnd(j - 1) && (t.k === 'num' || t.k === 'str' || (t.k === 'id' && !CONTINUING_WORDS.has(t.v)))) break;
      last = isOpen(j) ? match[j]! : j;
      j = last + 1;
    }
    return last;
  };
  /** Where a type annotation that starts at `s0` ends: at `=`, `,`, `;` or a close (and, for a return type, at the body `{` or `=>`). */
  const skipType = (s0: number, returnType: boolean): number => {
    let angle = 0;
    for (let j = s0; j < n; j++) {
      const t = toks[j]!;
      if (t.k === 'p') {
        if (t.v === '<') { angle++; continue; }
        if (t.v === '>' || t.v === '>>' || t.v === '>>>') { angle = Math.max(0, angle - t.v.length); continue; }
        if (isClose(j)) return j;
        if (angle === 0 && (t.v === '=' || t.v === ',' || t.v === ';')) return j;
        if (returnType && angle === 0 && t.v === '=>') return j;
        if (t.v === '{' && returnType && angle === 0 && j > s0 && !['|', '&', ':', '<', ',', '(', '=>', '?'].includes(toks[j - 1]!.v)) return j;
        if (isOpen(j)) { j = match[j]!; continue; }
      } else if (t.k === 'id' && angle === 0 && j > s0 && (t.v === 'of' || t.v === 'in') && !returnType) return j;
      else if (t.k === 'id' && t.nl && j > s0 && STATEMENT_WORDS.has(t.v) && angle === 0) return j;
    }
    return n;
  };

  // ---- bindings and their scopes
  const bindings: Binding[] = [];
  const skipEq = new Set<number>();
  const fns: Fn[] = [];
  const fnAt = new Map<number, Fn>();   // keyed by the parameter group's `(` (or a single parameter's token)
  const classBodies: [number, number][] = [];
  const scopeOf = (d: number): [number, number] => {
    const p = parent[d]!;
    if (p < 0) return [0, n - 1];
    if (isP(p, '(') && (isW(p - 1, 'for') || (isW(p - 1, 'await') && isW(p - 2, 'for')))) {
      const c = match[p]!;
      return [p, isP(c + 1, '{') ? match[c + 1]! : exprEnd(c + 1, false)];
    }
    return [p, match[p]! >= 0 ? match[p]! : n - 1];
  };
  const bind = (name: string, kind: BindingKind, at: number, scope: [number, number], extra: Partial<Binding> = {}): void => {
    if (name === '' || name === 'this') return;
    bindings.push({ name, kind, a: scope[0], b: scope[1], at, ...extra });
  };

  /** The targets of a destructuring pattern at `open` (marks its default `=` tokens as declarations). */
  const patternTargets = (open: number, out: Target[] = []): Target[] => {
    const close = match[open]!;
    if (close < 0) return out;
    const obj = isP(open, '{');
    for (const [a, b] of splitTop(open + 1, close - 1)) {
      if (a > b) continue;
      let s0 = a;
      if (isP(s0, '...')) s0++;
      let key: string | undefined;
      if (obj && !isP(a, '...')) {
        const eq0 = findTop(s0, b, '=');
        const colon = findTop(s0, eq0 >= 0 ? eq0 - 1 : b, ':');
        const kt = T(s0)!;
        key = kt.k === 'id' ? kt.v : kt.k === 'str' ? literalValues(kt.v)[0] : undefined;
        if (colon >= 0) s0 = colon + 1;
      }
      const eq = findTop(s0, b, '=');
      const te = eq >= 0 ? eq - 1 : b;
      if (eq >= 0) skipEq.add(eq);
      if (te >= s0 && (isP(s0, '{') || isP(s0, '[')) && match[s0] === te) {
        const inner = patternTargets(s0, []);
        out.push(...inner.map((x) => ({ ...x, key: x.key ?? key })));
        if (key !== undefined) out.push({ s: -1, e: -1, key });
      } else out.push({ s: s0, e: te, key });
    }
    return out;
  };
  const patternNames = (open: number): { name: string; at: number; key?: string }[] =>
    patternTargets(open).filter((t) => t.s >= 0 && t.s === t.e && T(t.s)?.k === 'id').map((t) => ({ name: toks[t.s]!.v, at: t.s, key: t.key }));
  const patternKeys = (open: number): string[] => patternTargets(open).map((t) => t.key).filter((k): k is string => k !== undefined);

  // Classes and enums. (classBodyOfKeyword / classNameAt: which body a `class` keyword opens, and the token of its name.)
  const classBodyOfKeyword = new Map<number, number>();
  const classNameAt = new Map<number, number>();
  for (let i = 0; i < n; i++) {
    if (isW(i, 'class') && !isP(i - 1, '.')) {
      let j = i + 1;
      let nameTok = -1;
      if (T(j)?.k === 'id' && !['extends', 'implements'].includes(toks[j]!.v)) { bind(toks[j]!.v, 'class', j, scopeOf(i)); nameTok = j; j++; }
      let angle = 0;
      for (; j < n; j++) {
        const t = toks[j]!;
        if (t.k === 'p' && t.v === '<') angle++;
        else if (t.k === 'p' && (t.v === '>' || t.v === '>>')) angle -= t.v.length;
        else if (isP(j, '{') && angle <= 0) break;
        else if (isOpen(j)) j = match[j]!;
        else if (t.k === 'p' && t.v === ';') { j = n; break; }
      }
      if (j < n && match[j]! > j) {
        classBodies.push([j, match[j]!]);
        classBodyOfKeyword.set(i, j);
        if (nameTok >= 0) classNameAt.set(j, nameTok);
      }
    }
    if (isW(i, 'enum') && !isP(i - 1, '.') && T(i + 1)?.k === 'id' && isP(i + 2, '{')) {
      bind(toks[i + 1]!.v, 'enum', i + 1, scopeOf(i));
      const close = match[i + 2]!;
      for (let j = i + 3; j < close; j++) if (isP(j, '=') && parent[j] === i + 2) skipEq.add(j);
    }
  }
  const inClass = (i: number): boolean => classBodies.some(([a, b]) => i > a && i < b);
  // Class fields (`x = 1;` directly in a class body) and type aliases (`type X = …`) are declarations, not writes.
  // A field's initializer is recorded (classFields): it is a value stored into the class's `this` (container tracking).
  const classFields: { body: number; eq: number; key?: string }[] = [];
  for (let i = 0; i < n; i++) {
    if (!isP(i, '=')) continue;
    const p = parent[i]!;
    if (p >= 0 && classBodies.some(([a]) => a === p)) {
      skipEq.add(i);
      // The member's first token: back to a `;`, a member body's `}`, the class body's `{` or a line break.
      let k = i - 1;
      while (k > p + 1) {
        if (isClose(k)) { k = match[k]!; if (toks[k]!.nl) break; k--; continue; }
        if (toks[k]!.nl || isP(k - 1, ';') || (isP(k - 1, '}') && parent[k - 1] === p)) break;
        k--;
      }
      while (k < i && T(k)?.k === 'id' && (MODIFIERS.has(toks[k]!.v) || toks[k]!.v === 'accessor') && !isP(k + 1, '=') && !isP(k + 1, ':') && !isP(k + 1, '?') && !isP(k + 1, '!')) k++;
      const kt = T(k);
      const key = kt === undefined ? undefined : kt.k === 'id' ? kt.v : kt.k === 'str' ? literalValues(kt.v)[0] : kt.k === 'num' ? kt.v : undefined;
      classFields.push({ body: p, eq: i, key });
      continue;
    }
    let j = i - 1;
    if (isP(j, '>')) { let d = 0; for (; j >= 0; j--) { if (isP(j, '>')) d++; else if (isP(j, '<') && --d === 0) break; } j--; }
    if (T(j)?.k === 'id' && isW(j - 1, 'type')) { skipEq.add(i); continue; }
    // A type-parameter default (`<T = X>`): an unclosed `<` before it on the same declaration.
    let d = 0;
    for (let k = i - 1; k >= 0 && k > i - 40; k--) {
      const t = toks[k]!;
      if (t.k === 'p' && [';', '{', '}', '(', ')', '='].includes(t.v)) break;
      if (isP(k, '>')) d++;
      else if (isP(k, '<')) { if (d === 0) { if (T(k - 1)?.k === 'id') skipEq.add(i); break; } d--; }
    }
  }

  // Imports.
  for (let i = 0; i < n; i++) {
    if (!isW(i, 'import') || isP(i - 1, '.') || isP(i + 1, '(') || isP(i + 1, '.')) continue;
    let j = i + 1;
    if (isW(j, 'type') && !isP(j + 1, ',') && !isW(j + 1, 'from')) j++;
    if (T(j)?.k === 'str') continue;
    // `import x = require('…')` (TypeScript import-equals).
    if (T(j)?.k === 'id' && isP(j + 1, '=')) { skipEq.add(j + 1); bind(toks[j]!.v, 'import', j, [0, n - 1], { spec: '', imported: 'default' }); continue; }
    let from = -1;
    for (let k = j; k < n && k < j + 400; k++) { if (isW(k, 'from') && T(k + 1)?.k === 'str') { from = k; break; } if (isP(k, ';')) break; if (isOpen(k)) k = match[k]!; }
    if (from < 0) continue;
    const spec = literalValues(toks[from + 1]!.v)[0] ?? '';
    for (let k = j; k < from; k++) {
      const t = toks[k]!;
      if (isP(k, '*') && isW(k + 1, 'as') && T(k + 2)?.k === 'id') { bind(toks[k + 2]!.v, 'import', k + 2, [0, n - 1], { spec, imported: '*' }); k += 2; continue; }
      if (isP(k, '{')) {
        for (const [a, b] of splitTop(k + 1, match[k]! - 1)) {
          let x = a;
          if (isW(x, 'type') && x < b) x++;
          if (x > b) continue;
          const importedTok = T(x)!;
          const imported = importedTok.k === 'str' ? (literalValues(importedTok.v)[0] ?? '') : importedTok.v;
          const local = isW(x + 1, 'as') && x + 2 <= b ? toks[x + 2]!.v : imported;
          bind(local, 'import', x, [0, n - 1], { spec, imported });
        }
        k = match[k]!;
        continue;
      }
      if (t.k === 'id' && t.v !== 'type') bind(t.v, 'import', k, [0, n - 1], { spec, imported: 'default' });
    }
  }

  // Parameter groups, function bodies and the functions' names.
  const heritageCall = (i: number): boolean => {
    for (let k = i - 1; k >= 0 && k > i - 30; k--) {
      const t = toks[k]!;
      if (t.k === 'id' && t.v === 'extends') return true;
      if (t.k === 'p' && [';', '{', '}', '='].includes(t.v)) return false;
    }
    return false;
  };
  /** A parameter list split at its top-level commas, commas inside a type's `<…>` not counted (`m: Map<string, number>`). */
  const splitParams = (s0: number, e: number): [number, number][] => {
    const out: [number, number][] = [];
    let a = s0;
    let angle = 0;
    for (let j = s0; j <= e; j++) {
      if (isOpen(j)) { j = match[j]!; continue; }
      if (isP(j, '<')) angle++;
      else if (isP(j, '>') || isP(j, '>>') || isP(j, '>>>')) angle = Math.max(0, angle - toks[j]!.v.length);
      else if (isP(j, ',') && angle === 0) { out.push([a, j - 1]); a = j + 1; }
    }
    if (a <= e || out.length > 0) out.push([a, e]);
    return out;
  };
  /** The `{` / `[` of every destructuring pattern in a parameter list or a `catch` clause (C16 reads their keys). */
  const paramPatterns: number[] = [];
  const params = (open: number, close: number, scope: [number, number], kind: 'param' | 'catch'): void => {
    for (const [a, b] of splitParams(open + 1, close - 1)) {
      let x = a;
      while (x <= b && T(x)?.k === 'id' && MODIFIERS.has(toks[x]!.v) && x < b) x++;
      if (isP(x, '...')) x++;
      if (x > b) continue;
      let end = x;
      if (isP(x, '{') || isP(x, '[')) { paramPatterns.push(x); for (const p of patternNames(x)) bind(p.name, kind, p.at, scope); end = match[x]!; } else if (T(x)?.k === 'id') bind(toks[x]!.v, kind, x, scope);
      let j = end + 1;
      if (isP(j, '?')) j++;
      if (isP(j, ':')) j = skipType(j + 1, false);
      if (isP(j, '=')) skipEq.add(j);
    }
  };
  for (let i = 0; i < n; i++) {
    if (isP(i, '(') && match[i]! > i) {
      const c = match[i]!;
      let body = -1;
      let arrow = -1;
      if (isP(c + 1, '=>')) arrow = c + 1;
      else if (isP(c + 1, ':')) { const e = skipType(c + 2, true); if (isP(e, '=>')) arrow = e; else if (isP(e, '{')) body = e; }
      else if (isP(c + 1, '{')) body = c + 1;
      if (arrow < 0 && body < 0) continue;
      const prev = T(i - 1);
      if (arrow < 0 && prev !== undefined && prev.k === 'id' && ['if', 'for', 'while', 'switch', 'with', 'await'].includes(prev.v)) continue;
      if (arrow < 0 && heritageCall(i)) continue;
      const fn: Fn = { open: i, close: c };
      if (body >= 0) fn.body = [body, match[body]!];
      else if (isP(arrow + 1, '{')) fn.body = [arrow + 1, match[arrow + 1]!];
      else fn.expr = [arrow + 1, exprEnd(arrow + 1, true)];
      const scope: [number, number] = [i, fn.body?.[1] ?? fn.expr![1]];
      if (prev !== undefined && prev.k === 'id' && prev.v === 'catch') { params(i, c, scope, 'catch'); continue; }
      params(i, c, scope, 'param');
      fns.push(fn);
      fnAt.set(i, fn);
      // `function name(` / `function name<T>(` / `function* name(`: a function declaration (or a named function expression).
      let k = i - 1;
      if (isP(k, '>')) { let d = 0; for (; k >= 0; k--) { if (isP(k, '>')) d++; else if (isP(k, '>>')) d += 2; else if (isP(k, '<') && --d <= 0) break; } k--; }
      if (T(k)?.k === 'id' && (isW(k - 1, 'function') || (isP(k - 1, '*') && isW(k - 2, 'function')))) {
        const declStmt = !(isP(k - 2, '=') || isP(k - 2, '(') || isP(k - 2, ',') || isP(k - 2, ':') || isW(k - 2, 'return'));
        bind(toks[k]!.v, 'function', k, declStmt ? scopeOf(k - 1) : scope, { fn });
      }
    }
    // A single-identifier arrow parameter: `x => …`, `async x => …`.
    if (T(i)?.k === 'id' && isP(i + 1, '=>') && !isP(i - 1, '.')) {
      const fn: Fn = { open: i, close: i };
      if (isP(i + 2, '{')) fn.body = [i + 2, match[i + 2]!]; else fn.expr = [i + 2, exprEnd(i + 2, true)];
      bind(toks[i]!.v, 'param', i, [i, fn.body?.[1] ?? fn.expr![1]]);
      fns.push(fn);
      fnAt.set(i, fn);
    }
  }
  /** The function an initializer is, when it is a function or arrow expression. */
  const fnOfInit = (s0: number): Fn | undefined => {
    let j = s0;
    if (isW(j, 'async')) j++;
    if (isW(j, 'function')) { j++; if (isP(j, '*')) j++; if (T(j)?.k === 'id' && !isP(j, '(')) j++; if (isP(j, '<')) { const g = angleClose(j); if (g > j) j = g + 1; } }
    else if (isP(j, '<')) { const g = angleClose(j); if (g > j) j = g + 1; }
    return fnAt.get(j);
  };

  // const / let / var.
  const destructuredFrom: { open: number; from: readonly [number, number] }[] = [];
  for (let i = 0; i < n; i++) {
    if (!(isW(i, 'const') || isW(i, 'let') || isW(i, 'var')) || isP(i - 1, '.') || isP(i - 1, '?.')) continue;
    if (!(T(i + 1)?.k === 'id' || isP(i + 1, '{') || isP(i + 1, '['))) continue;
    if (isW(i + 1, 'enum')) continue;
    const scope = scopeOf(i);
    let j = i + 1;
    for (;;) {
      let names: { name: string; at: number }[];
      let pattern = -1;
      if (isP(j, '{') || isP(j, '[')) { pattern = j; names = patternNames(j); j = match[j]! + 1; } else if (T(j)?.k === 'id') { names = [{ name: toks[j]!.v, at: j }]; j++; } else break;
      if (isP(j, '!')) j++;
      if (isP(j, ':')) j = skipType(j + 1, false);
      if (isP(j, '=')) {
        skipEq.add(j);
        const a = j + 1;
        const e = exprEnd(a, true);
        if (pattern >= 0) for (const x of names) bind(x.name, 'pattern', x.at, scope, { from: [a, e], key: (x as { key?: string }).key });
        else bind(names[0]!.name, 'init', names[0]!.at, scope, { init: [a, e], from: [a, e], fn: fnOfInit(a) });
        if (pattern >= 0) destructuredFrom.push({ open: pattern, from: [a, e] });
        j = e + 1;
      } else if (isW(j, 'of') || isW(j, 'in')) {
        for (const x of names) bind(x.name, 'loop', x.at, scope);
        break;
      } else for (const x of names) bind(x.name, pattern >= 0 ? 'pattern' : 'noinit', x.at, scope);
      if (isP(j, ',')) { j++; continue; }
      break;
    }
  }

  const byName = new Map<string, Binding[]>();
  for (const b of bindings) { const l = byName.get(b.name) ?? []; l.push(b); byName.set(b.name, l); }
  /** The binding an identifier at token `at` resolves to (the innermost scope that holds it), or undefined: a global. */
  const resolve = (name: string, at: number): Binding | undefined => {
    let best: Binding | undefined;
    for (const b of byName.get(name) ?? []) if (at >= b.a && at <= b.b && (best === undefined || b.a >= best.a)) best = b;
    return best;
  };
  /**
   * isExprEnd, and also a contextual word this file declares as a binding (`const get = () => JSON; get().parse = f` and
   * `const { freeze: set } = Object; set(JSON)`: `get`, `set`, `async`, `of`, `type`, … are names here, not keywords).
   */
  const isEnd = (i: number): boolean => isExprEnd(i) || (T(i)?.k === 'id' && byName.has(toks[i]!.v));

  // ---- writes (collected before the classification, which needs the re-assignments)
  const writes: Write[] = [];
  const assignPatterns: { open: number; from: readonly [number, number] }[] = [];
  // Destructuring assignments `[a, b] = …`, `({ a } = …)`: their defaults are not writes.
  for (let i = 0; i < n; i++) {
    if (!isP(i, '=') || skipEq.has(i)) continue;
    const c = i - 1;
    if (!(isP(c, '}') || isP(c, ']')) || match[c]! < 0) continue;
    const o = match[c]!;
    if (isExprEnd(o - 1) || isP(o - 1, '?.') || isP(o - 1, '!')) continue;
    const rhs: [number, number] = [i + 1, exprEnd(i + 1, true)];
    assignPatterns.push({ open: o, from: rhs });
    for (const t of patternTargets(o)) if (t.s >= 0) writes.push({ s: t.s, e: t.e, op: 'destructuring assignment', rhs: null, at: t.s });
    skipEq.add(i);
  }
  /** The first index of the postfix chain that ends at `e` (a member, index, call, non-null or tagged-template chain). */
  const chainBack = (e: number): number => {
    let j = e;
    for (;;) {
      const t = T(j);
      if (t === undefined) return 0;
      if (t.k === 'p' && t.v === '!' && isExprEnd(j - 1)) { j--; continue; }
      if (isClose(j)) {
        const o = match[j]!;
        const p = o - 1;
        if (!isP(o, '{') && p >= 0 && (isEnd(p) || isP(p, '?.') || (isP(p, '!') && isEnd(p - 1)))) { j = isP(p, '?.') ? p - 1 : p; continue; }
        if (isP(o, '(') && isP(p, '>')) { let d = 0; let k = p; for (; k >= 0; k--) { if (isP(k, '>')) d++; else if (isP(k, '>>')) d += 2; else if (isP(k, '<') && --d <= 0) break; } if (k > 0 && isEnd(k - 1)) { j = k - 1; continue; } }
        return o;
      }
      if (t.k === 'id' || t.k === 'num' || t.k === 'str') {
        if (isP(j - 1, '.') || isP(j - 1, '?.')) { j -= 2; continue; }
        if (isW(j - 1, 'new')) return j - 1;
        return j;
      }
      return j + 1;
    }
  };
  /** The last index of the postfix chain that starts at `s0`. */
  const chainFwdEnd = (s0: number): number => {
    let j = s0;
    if (isW(j, 'new')) j++;
    j = isOpen(j) ? match[j]! + 1 : j + 1;
    for (;;) {
      if ((isP(j, '.') || isP(j, '?.')) && T(j + 1)?.k === 'id') { j += 2; continue; }
      if (isP(j, '?.') && (isP(j + 1, '(') || isP(j + 1, '['))) { j = match[j + 1]! + 1; continue; }
      if ((isP(j, '(') || isP(j, '[')) && match[j]! > j) { j = match[j]! + 1; continue; }
      if (T(j)?.k === 'tplo') { j = match[j]! + 1; continue; }
      if (isP(j, '!') && (isP(j + 1, '.') || isP(j + 1, '?.') || isP(j + 1, '[') || isP(j + 1, '('))) { j++; continue; }
      return j - 1;
    }
  };
  const OP_NAMES: Record<string, string> = { '=': 'assignment', '&&=': 'logical assignment', '||=': 'logical assignment', '??=': 'logical assignment' };
  for (let i = 0; i < n; i++) {
    const t = toks[i]!;
    if (t.k === 'p' && ASSIGN_OPS.has(t.v) && !skipEq.has(i)) {
      const st = chainBack(i - 1);
      if (st > i - 1) continue;
      const rhs: Write['rhs'] = t.v === '=' || LOGICAL_ASSIGN.has(t.v) ? [i + 1, exprEnd(i + 1, true)] : 'primitive';
      writes.push({ s: st, e: i - 1, op: OP_NAMES[t.v] ?? 'compound assignment', rhs, at: i });
    } else if (t.k === 'p' && (t.v === '++' || t.v === '--')) {
      const op = t.v === '++' ? 'increment' : 'decrement';
      if (isExprEnd(i - 1) && !t.nl) writes.push({ s: chainBack(i - 1), e: i - 1, op, rhs: 'primitive', at: i });
      else if (i + 1 < n) writes.push({ s: i + 1, e: chainFwdEnd(i + 1), op, rhs: 'primitive', at: i });
    } else if (t.k === 'id' && t.v === 'delete' && !isP(i - 1, '.') && !isP(i - 1, '?.') && i + 1 < n
      // not a method or property NAMED delete: `delete(k: string): …`, `delete(k) { … }`, `{ delete: 1 }`, `delete?(): …`
      && !fnAt.has(i + 1) && !(isP(i + 1, '(') && (isP(match[i + 1]! + 1, ':') || match[i + 1] === i + 2 || (T(i + 2)?.k === 'id' && (isP(i + 3, ':') || isP(i + 3, '?')))))
      && !(T(i + 1)?.k === 'p' && [':', ',', '}', '?', ';', ')', '='].includes(toks[i + 1]!.v))) {
      writes.push({ s: i + 1, e: chainFwdEnd(i + 1), op: 'delete', rhs: 'primitive', at: i });
    } else if (t.k === 'id' && t.v === 'for') {
      let o = i + 1;
      if (isW(o, 'await')) o++;
      if (!isP(o, '(') || ['const', 'let', 'var'].includes(T(o + 1)?.v ?? '') || isP(o + 1, ';')) continue;
      const head = top(o + 1, match[o]! - 1);
      const semi = head.find((j) => isP(j, ';'));
      const ofIdx = head.find((j) => (isW(j, 'of') || isW(j, 'in')) && (semi === undefined || j < semi));
      if (ofIdx === undefined) continue;
      if (isP(o + 1, '{') || isP(o + 1, '[')) { for (const x of patternTargets(o + 1)) if (x.s >= 0) writes.push({ s: x.s, e: x.e, op: 'for-in/of assignment', rhs: null, at: x.s }); } else writes.push({ s: o + 1, e: ofIdx - 1, op: 'for-in/of assignment', rhs: null, at: o + 1 });
    }
  }

  // ---- chains and freshness
  const literalKey = (open: number): string[] => {
    const c = match[open]!;
    if (c === open + 2 && (T(open + 1)?.k === 'str' || T(open + 1)?.k === 'num')) return T(open + 1)!.k === 'num' ? [toks[open + 1]!.v] : literalValues(toks[open + 1]!.v);
    if (c === open + 3 && T(open + 1)?.k === 'tplo' && T(open + 2)?.k === 'tplc') return literalValues(s.noComments.slice(toks[open + 1]!.at + 1, toks[open + 2]!.at));
    return [];
  };
  const parseChain = (s0: number, e: number): Chain => {
    const t = T(s0);
    const fail: Chain = { root: { kind: 'lit', at: s0 }, steps: [], ok: false };
    if (t === undefined || s0 > e) return fail;
    let root: Root;
    let j: number;
    if (t.k === 'id' && t.v === 'new') {
      let k = s0 + 1;
      const parts: string[] = [];
      while (T(k)?.k === 'id') { parts.push(toks[k]!.v); if (isP(k + 1, '.')) k += 2; else { k++; break; } }
      if (isP(k, '<')) { const g = angleClose(k); if (g > k) k = g + 1; }
      if (isP(k, '(')) k = match[k]! + 1;
      root = { kind: 'new', name: parts.join('.'), at: s0 };
      j = k;
    } else if (t.k === 'id') { root = { kind: 'id', name: t.v, at: s0 }; j = s0 + 1; }
    else if (isP(s0, '(') && match[s0]! > s0) { root = { kind: 'group', open: s0, close: match[s0]! }; j = match[s0]! + 1; }
    else if (isOpen(s0)) { root = { kind: 'lit', at: s0 }; j = match[s0]! + 1; }   // an array, object or template literal
    else if (t.k === 'num' || t.k === 'str' || isP(s0, '/')) { root = { kind: 'lit', at: s0 }; j = s0 + 1; }
    else return fail;
    const steps: Step[] = [];
    while (j <= e) {
      const u = toks[j]!;
      if ((u.v === '.' || u.v === '?.') && u.k === 'p' && T(j + 1)?.k === 'id' && j + 1 <= e) { steps.push({ kind: 'member', names: [toks[j + 1]!.v], at: j + 1 }); j += 2; continue; }
      if (u.k === 'p' && u.v === '?.' && (isP(j + 1, '(') || isP(j + 1, '['))) { j++; continue; }
      if (u.k === 'p' && u.v === '(' && match[j]! > j) { steps.push({ kind: 'call', names: [], at: j, open: j }); j = match[j]! + 1; continue; }
      if (u.k === 'p' && u.v === '[' && match[j]! > j) { steps.push({ kind: 'index', names: literalKey(j), at: j, open: j }); j = match[j]! + 1; continue; }
      if (u.k === 'tplo') { steps.push({ kind: 'call', names: [], at: j }); j = match[j]! + 1; continue; }
      if (u.k === 'p' && u.v === '!') { j++; continue; }
      if (u.k === 'p' && u.v === '<') { const g = angleClose(j); if (g > j && isP(g + 1, '(')) { j = g + 1; continue; } }
      return { root, steps, ok: false };
    }
    return { root, steps, ok: j === e + 1 };
  };

  // ---- container tracking: the DEPTH of a value, and how values are related
  //
  // A value's depth d says how far it is fresh: d = 0, it may be shared (the core's, a library's, a built-in); d >= 1, the
  // value itself was made by this file, so writing INTO it is allowed, and what is read off it has depth d - 1. A literal
  // that holds a shared value has depth 1 (`{ c: crypto }`: writing `box.k = 1` is fine, `box.c.x = 1` writes into
  // crypto); Infinity is fresh all the way down. Every binding of the file (and one pseudo binding per class body, for
  // `this` and the class's statics) is a NODE whose depth is the minimum of its initializer, its re-assignments, and every
  // value STORED into it at any level: `box.c = v` (level 1), `box.a.c = v` (level 2), `out.push(v)`, `m.set(k, v)`,
  // `s.add(v)`, `xs.unshift(v)`, `xs.splice(i, n, v)`, `xs.fill(v)`, `Object.assign(box, src)`, a class field
  // `x = v`. A store of a value of depth v at level L bounds the node by L + v (by key, for a known first property name:
  // `{ items: [], total: found.total }` keeps `items` fresh). Stores travel along RELATIONS between nodes (an alias, a
  // value read off another node, a node placed inside another, a function returning a node, a copy's elements), so a
  // store through `alias`, `out.at(0)`, `m.get(k)` or `g()` reaches the node it lands in. When in doubt the analysis
  // takes the smaller depth (a false finding is fixed by copying; a missed write is not fixed at all).
  const INF = Number.POSITIVE_INFINITY;
  /** Store levels and relation offsets are capped here; a capped level is SHALLOWER, which only adds findings. */
  const MAXL = 12;
  const cap = (x: number): number => Math.min(x, MAXL);
  const dec = (x: number): number => Math.max(0, x - 1);
  const SHARED_KINDS: ReadonlySet<BindingKind> = new Set(['import', 'param', 'catch', 'loop', 'pattern']);

  // Pseudo nodes for classes (`this` inside the body; the class's own binding is the same object for statics).
  const pseudoOfBody = new Map<number, Binding>();
  for (const [a, b] of classBodies) pseudoOfBody.set(a, { name: 'this', kind: 'class', a, b, at: a });
  const classAt = (i: number): Binding | undefined => {
    let best: [number, number] | undefined;
    for (const cb of classBodies) if (i > cb[0] && i < cb[1] && (best === undefined || cb[0] > best[0])) best = cb;
    return best === undefined ? undefined : pseudoOfBody.get(best[0]);
  };
  const pseudoOfClassBinding = (b: Binding): Binding | undefined => {
    for (const [body, nameTok] of classNameAt) if (nameTok === b.at) return pseudoOfBody.get(body);
    return undefined;
  };
  const nodes: Binding[] = [...bindings, ...pseudoOfBody.values()];

  // State (only ever lowered, so the fixpoint below ends).
  // genD bounds every member; keyD is what the initializer literal puts under a name; restD bounds the members that
  // literal does not name (what a spread may have copied in: `{ ...base, extra: [] }` keeps `extra` fresh whatever base
  // holds); keyC bounds a named member by every store under that name (`box.c = v`, `box.c.x = v`, a class field).
  const genD = new Map<Binding, number>();
  const keyD = new Map<Binding, Map<string, number>>();
  const keyC = new Map<Binding, Map<string, number>>();
  const restD = new Map<Binding, number>();
  const ownKeys = new Map<Binding, Set<string>>();
  const fnRet = new Map<Fn, number>();
  const generators = new Set<Fn>();
  const moduleScoped = (b: Binding): boolean => moduleShared && b.a === 0 && b.b === n - 1 && b.kind !== 'import';
  const genOf = (b: Binding): number => (SHARED_KINDS.has(b.kind) || moduleScoped(b) ? 0 : genD.get(b) ?? INF);
  const totalOf = (b: Binding): number => {
    let t = Math.min(genOf(b), restD.get(b) ?? INF);
    if (t === 0) return 0;
    for (const v of keyD.get(b)?.values() ?? []) t = Math.min(t, 1 + v);
    for (const v of keyC.get(b)?.values() ?? []) t = Math.min(t, 1 + v);
    return t;
  };
  /** The depth of `b.<key>` (`key` undefined: a computed index). An inherited built-in member is shared unless the key is own. */
  const readOf = (b: Binding, key: string | undefined): number => {
    if (key === undefined) return dec(totalOf(b));
    let r = dec(genOf(b));
    const kd = keyD.get(b)?.get(key);
    r = Math.min(r, kd !== undefined ? kd : dec(restD.get(b) ?? INF), keyC.get(b)?.get(key) ?? INF);
    if (INHERITED_NAMES.has(key) && !(ownKeys.get(b)?.has(key) ?? false)) r = 0;
    return r;
  };

  /**
   * A relation between the value of an expression and a node n: they share one object, found `vl` levels below the value
   * and `nl` levels below n (0/0: the value IS n; 0/k: the value is read k levels off n; k/0: the value holds n k levels
   * down). `kv` / `kn`: the first property name on each path, when known.
   */
  interface Rel { n: Binding; vl: number; nl: number; kv?: string; kn?: string }
  interface Val { d: number; r: Rel[] }
  const NONE: Val = { d: INF, r: [] };
  const SHARED_VAL: Val = { d: 0, r: [] };
  const relOf = (b: Binding): Rel => ({ n: b, vl: 0, nl: 0 });
  /** The value one level below (a member read, a call's result, an element). */
  const readRels = (r: readonly Rel[], name?: string): Rel[] => {
    const out: Rel[] = [];
    for (const x of r) {
      if (x.vl >= 1) {
        if (x.vl === 1 && x.kv !== undefined && name !== undefined && name !== x.kv) continue;
        out.push({ n: x.n, vl: x.vl - 1, nl: x.nl, kn: x.kn });
      } else out.push({ n: x.n, vl: 0, nl: cap(x.nl + 1), kn: x.nl === 0 ? name : x.kn });
    }
    return out;
  };
  /** The value placed `by` levels down inside a new container (under `key` when known). */
  const wrapRels = (r: readonly Rel[], key?: string, by = 1): Rel[] => r.map((x) => ({ n: x.n, vl: cap(x.vl + by), nl: x.nl, kv: key, kn: x.kn }));
  /** The members of the value copied into a new container (spread, `slice`, `Object.values`, a Set of it, …). */
  const spreadRels = (r: readonly Rel[]): Rel[] => r.map((x) => (x.vl >= 1 ? { ...x } : { n: x.n, vl: 1, nl: cap(x.nl + 1), kn: x.nl === 0 ? undefined : x.kn }));
  const union = (...vs: Val[]): Val => ({ d: Math.min(INF, ...vs.map((v) => v.d)), r: vs.flatMap((v) => v.r) });

  /** `[s, e]` without `await`, `as` / `satisfies` casts, trailing `!` and wrapping parentheses. */
  const stripExpr = (s0: number, e0: number): [number, number] => {
    let s1 = s0;
    let e = e0;
    for (;;) {
      while (s1 <= e && isW(s1, 'await')) s1++;
      if (s1 > e) return [s1, e];
      const asAt = top(s1, e).find((j) => j > s1 && (isW(j, 'as') || isW(j, 'satisfies')) && (isEnd(j - 1) || isP(j - 1, '}')));
      if (asAt !== undefined) { e = asAt - 1; continue; }
      if (e > s1 && isP(e, '!')) { e--; continue; }
      if (isP(s1, '(') && match[s1] === e) { s1++; e--; continue; }
      return [s1, e];
    }
  };

  // Functions: their returns (generators and functions that yield are treated as returning a shared value).
  const ownFnOf = (j: number): Fn | undefined => fns.filter((f) => f.body !== undefined && f.body[0] < j && f.body[1] > j).sort((x, y) => y.body![0] - x.body![0])[0];
  const returnsOf = (fn: Fn): [number, number][] => {
    if (fn.expr !== undefined) return [[fn.expr[0], fn.expr[1]]];
    const out: [number, number][] = [];
    const [a, b] = fn.body!;
    for (let j = a + 1; j < b; j++) {
      if (!isW(j, 'return') || isP(j - 1, '.')) continue;
      if (ownFnOf(j) !== fn) continue;
      const e = exprEnd(j + 1, false);
      if (e >= j + 1) out.push([j + 1, e]);
    }
    return out;
  };
  for (const fn of fns) {
    let k = fn.open - 1;
    if (T(k)?.k === 'id' && !isW(k, 'function')) k--;
    if (isP(k, '*') || isP(fn.open - 1, '*')) generators.add(fn);
    if (fn.body !== undefined) for (let j = fn.body[0] + 1; j < fn.body[1]; j++) if (isW(j, 'yield') && !isP(j - 1, '.') && ownFnOf(j) === fn) { generators.add(fn); break; }
  }
  const fnVal = (fn: Fn): Val => {
    if (generators.has(fn)) return { d: 1, r: [] };
    const r: Rel[] = [];
    for (const [a, e] of returnsOf(fn)) r.push(...wrapRels(ev(a, e).r));
    return { d: 1 + (fnRet.get(fn) ?? INF), r };
  };
  const fnStartingAt = (s1: number, e: number): Fn | undefined => {
    const fn = fnOfInit(s1);
    if (fn === undefined) return undefined;
    const end = fn.body?.[1] ?? fn.expr![1];
    return end >= e ? fn : undefined;
  };

  /**
   * The literal at `open` (`{…}` or `[…]`): `gen` bounds every member (array elements, computed keys), `keys` the named
   * ones (a later entry of the same name replaces an earlier one), `rest` the members a spread may have copied in under
   * names the literal does not list after it; its own keys and its relations.
   */
  const literalShape = (open: number): { gen: number; rest: number; keys: Map<string, number>; own: Set<string>; r: Rel[] } => {
    const close = match[open]!;
    let gen = INF;
    let rest = INF;
    const keys = new Map<string, number>();
    const own = new Set<string>();
    const r: Rel[] = [];
    if (close < 0) return { gen: 0, rest: 0, keys, own, r };
    const arr = isP(open, '[');
    for (const [a, b] of splitTop(open + 1, close - 1)) {
      if (a > b) continue;
      if (isP(a, '...')) {
        const v = ev(a + 1, b);
        const sd = Math.max(1, v.d);
        if (arr) gen = Math.min(gen, sd);
        else { rest = Math.min(rest, sd); for (const [k, kd] of keys) keys.set(k, Math.min(kd, sd - 1)); }
        r.push(...spreadRels(v.r));
        continue;
      }
      if (arr) { const v = ev(a, b); gen = Math.min(gen, 1 + v.d); r.push(...wrapRels(v.r)); continue; }
      const colon = findTop(a, b, ':');
      let key: string | undefined;
      let v: Val;
      if (colon >= 0) {
        const kt = T(a)!;
        if (colon === a + 1) key = kt.k === 'id' ? kt.v : kt.k === 'str' ? literalValues(kt.v)[0] : kt.k === 'num' ? kt.v : undefined;
        else if (isP(a, '[') && match[a] === colon - 1) key = literalKey(a)[0];
        v = ev(colon + 1, b);
      } else if (a === b && T(a)?.k === 'id') {
        key = toks[a]!.v;
        v = ev(a, a);
      } else {
        // A method (`m() {…}`, `async m() {…}`, `*m() {…}`; accessors are C11's): a function value.
        let fn: Fn | undefined;
        for (let j = a; j <= b && fn === undefined; j++) if (isP(j, '(')) fn = fnAt.get(j);
        let kk = a;
        while (kk < b && (isW(kk, 'async') || isP(kk, '*') || ((isW(kk, 'get') || isW(kk, 'set')) && !isP(kk + 1, '(')))) kk++;
        const kt = T(kk)!;
        key = kt.k === 'id' ? kt.v : kt.k === 'str' ? literalValues(kt.v)[0] : undefined;
        v = fn === undefined ? SHARED_VAL : fnVal(fn);
      }
      r.push(...wrapRels(v.r, key));
      if (key === undefined) gen = Math.min(gen, 1 + v.d);
      else { keys.set(key, v.d); own.add(key); }
    }
    return { gen, rest, keys, own, r };
  };
  const shapeTotal = (sh: { gen: number; rest: number; keys: Map<string, number> }): number => {
    let t = Math.min(sh.gen, sh.rest);
    for (const v of sh.keys.values()) t = Math.min(t, 1 + v);
    return t;
  };

  /** The value of the identifier `name` at token `at`. */
  const idVal = (name: string, at: number): Val => {
    if (name === 'this' || name === 'super') { const p = classAt(at); return p === undefined ? SHARED_VAL : { d: totalOf(p), r: [relOf(p)] }; }
    const b = resolve(name, at);
    if (b === undefined) return LITERAL_WORDS.has(name) ? NONE : SHARED_VAL;
    return { d: totalOf(b), r: [relOf(b)] };
  };
  const argRanges = (open: number | undefined): [number, number][] => (open === undefined || match[open]! <= open ? [] : splitTop(open + 1, match[open]! - 1).filter(([a, b]) => a <= b));
  /** An argument's value; a spread argument stands for the elements it spreads. */
  const argVal = (a: number, b: number): Val => {
    if (isP(a, '...')) { const v = ev(a + 1, b); return { d: dec(v.d), r: readRels(v.r) }; }
    return ev(a, b);
  };
  const argsMin = (args: [number, number][]): Val => union(NONE, ...args.map(([a, b]) => argVal(a, b)));
  const placed = (v: Val): Val => ({ d: v.d === INF ? INF : 1 + v.d, r: wrapRels(v.r) });

  /** `new X(…)`. */
  const newVal = (name: string, at: number): Val => {
    let k = at + 1;
    while (T(k)?.k === 'id') { if (isP(k + 1, '.')) k += 2; else { k++; break; } }
    if (isP(k, '<')) { const g = angleClose(k); if (g > k) k = g + 1; }
    const args = isP(k, '(') ? argRanges(k) : [];
    const a0 = args[0] === undefined ? undefined : argVal(args[0][0], args[0][1]);
    if (name.includes('.') || name === '') return SHARED_VAL;
    const b = resolve(name, at);
    if (b !== undefined) {
      const p = b.kind === 'class' ? pseudoOfClassBinding(b) : undefined;
      return p === undefined ? SHARED_VAL : { d: totalOf(p), r: [relOf(p)] };
    }
    if (!FRESH_CONSTRUCTORS.has(name)) return SHARED_VAL;
    if (name === 'Map' || name === 'WeakMap') return a0 === undefined ? NONE : { d: Math.max(1, dec(a0.d)), r: spreadRels(readRels(a0.r)) };
    if (name === 'Set' || name === 'WeakSet') return a0 === undefined ? NONE : { d: Math.max(1, a0.d), r: spreadRels(a0.r) };
    if (name === 'Object') return a0 ?? NONE;   // `new Object(x)` IS x when x is an object
    if (/Array$/.test(name) && name !== 'Array' && name !== 'ArrayBuffer') return a0 ?? NONE;   // a typed array over a buffer is a view of it
    if (name === 'DataView') return a0 ?? NONE;
    if (name === 'Array' || /Error$/.test(name)) return placed(argsMin(args));
    return NONE;
  };

  /** A call of a global function (`String(x)`, `Array(x)`, …). */
  const globalCallVal = (name: string, args: [number, number][]): Val => {
    if (!FRESH_GLOBAL_FUNCTIONS.has(name)) return SHARED_VAL;
    if (name === 'Array') return placed(argsMin(args));
    return NONE;
  };
  /** A FRESH_STATIC_CALLS call (`Object.values(o)`, `Array.from(xs)`, `JSON.parse(s)`, …). */
  const staticVal = (name: string, args: [number, number][]): Val => {
    const a = args.map(([x, y]) => argVal(x, y));
    const a0 = a[0];
    if (a0 === undefined) return NONE;
    switch (name) {
      case 'Object.values': case 'Object.create': case 'Promise.all': case 'Promise.allSettled':
        return { d: Math.max(1, a0.d), r: spreadRels(a0.r) };
      case 'Object.entries': return { d: Math.max(1, a0.d), r: [...spreadRels(a0.r), ...wrapRels(spreadRels(a0.r))] };
      case 'Object.fromEntries': return { d: Math.max(1, dec(a0.d)), r: spreadRels(readRels(a0.r)) };
      case 'Array.from': return a[1] !== undefined ? { d: Math.max(1, a[1].d), r: a[1].r } : { d: Math.max(1, a0.d), r: spreadRels(a0.r) };
      case 'Array.of': return placed(union(NONE, ...a));
      default: return NONE;
    }
  };
  /** A call of method `m` on a receiver `recv` (the built-in meaning of the name; see METHOD_RESULTS). */
  const methodVal = (m: string | undefined, recv: Val, args: [number, number][]): Val => {
    const kind = m === undefined ? undefined : METHOD_RESULTS.get(m);
    const a = (): Val[] => args.map(([x, y]) => argVal(x, y));
    switch (kind) {
      case 'primitive': return NONE;
      case 'copy': {
        const extra = m === 'concat' || m === 'with' || m === 'toSpliced' ? a() : [];
        return { d: Math.max(1, Math.min(recv.d, ...extra.map((v) => v.d))), r: [...spreadRels(recv.r), ...extra.flatMap((v) => [...wrapRels(v.r), ...spreadRels(v.r)])] };
      }
      case 'flat': return { d: recv.d === INF ? INF : 1, r: [...spreadRels(recv.r), ...spreadRels(readRels(recv.r))] };
      case 'map': { const f = a()[0]; return f === undefined ? NONE : { d: Math.max(1, f.d), r: f.r }; }
      case 'flatMap': { const f = a()[0]; return f === undefined ? NONE : { d: Math.max(1, dec(f.d)), r: [...f.r, ...spreadRels(readRels(f.r))] }; }
      case 'parse': return union(NONE, ...a());
      case 'receiver': case 'bind': return recv;
      case 'element': case 'call': return { d: dec(recv.d), r: readRels(recv.r) };
      default: return { d: recv.d === INF ? INF : 0, r: recv.r };
    }
  };

  /** The value of chain `c` up to (not including) step `upto`. */
  const evChain = (c: Chain, upto: number): Val => {
    const r = c.root;
    let v: Val;
    let rootNode: Binding | undefined;
    if (r.kind === 'lit') {
      if (isP(r.at, '{') || isP(r.at, '[')) { const sh = literalShape(r.at); v = { d: shapeTotal(sh), r: sh.r }; } else v = NONE;
    } else if (r.kind === 'group') v = ev(r.open + 1, r.close - 1);
    else if (r.kind === 'new') v = newVal(r.name, r.at);
    else {
      v = idVal(r.name, r.at);
      rootNode = v.r.length === 1 && v.r[0]!.vl === 0 && v.r[0]!.nl === 0 ? v.r[0]!.n : undefined;
    }
    const isGlobalRoot = r.kind === 'id' && r.name !== 'this' && r.name !== 'super' && resolve(r.name, r.at) === undefined;
    for (let k = 0; k < upto; k++) {
      const st = c.steps[k]!;
      const next = c.steps[k + 1];
      if (st.kind !== 'call' && next !== undefined && next.kind === 'call' && k + 1 < upto) {
        const args = argRanges(next.open);
        const stat = k === 0 && isGlobalRoot && r.kind === 'id' ? st.names.find((m) => FRESH_STATIC_CALLS.has(`${r.name}.${m}`)) : undefined;
        if (stat !== undefined && r.kind === 'id') v = staticVal(`${r.name}.${stat}`, args);
        else v = methodVal(st.names.find((m) => METHOD_RESULTS.has(m)) ?? st.names[0], v, args);
        k++;
        continue;
      }
      if (st.kind === 'call') {
        if (k === 0 && isGlobalRoot && r.kind === 'id') v = globalCallVal(r.name, argRanges(st.open));
        else if (k === 0 && rootNode !== undefined && rootNode.fn !== undefined && moduleScoped(rootNode)) v = { d: fnRet.get(rootNode.fn) ?? INF, r: readRels(v.r) };
        else v = { d: dec(v.d), r: readRels(v.r) };
        continue;
      }
      const name = st.names[0];
      let d = k === 0 && rootNode !== undefined ? readOf(rootNode, name) : dec(v.d);
      if (!(k === 0 && rootNode !== undefined) && name !== undefined && INHERITED_NAMES.has(name)) d = 0;
      v = { d, r: readRels(v.r, name) };
    }
    return v;
  };

  /** The value of the expression [s0, e0]: its depth and its relations to the file's nodes. */
  function ev(s0: number, e0: number): Val {
    const [s1, e] = stripExpr(s0, e0);
    if (s1 > e) return NONE;
    const t0 = toks[s1]!;
    if (t0.k === 'id' && ['typeof', 'void', 'delete'].includes(t0.v)) return NONE;
    if (t0.k === 'p' && ['!', '~', '+', '-', '++', '--'].includes(t0.v)) return NONE;
    const fn = fnStartingAt(s1, e);
    if (fn !== undefined) return fnVal(fn);
    const tops = top(s1, e);
    const commas = tops.filter((j) => isP(j, ','));
    if (commas.length > 0) return ev(commas[commas.length - 1]! + 1, e);
    const q = tops.find((j) => isP(j, '?'));
    if (q !== undefined) {
      let d = 0;
      const colon = tops.find((j) => { if (j <= q) return false; if (isP(j, '?')) d++; else if (isP(j, ':')) { if (d === 0) return true; d--; } return false; });
      return colon === undefined ? SHARED_VAL : union(ev(q + 1, colon - 1), ev(colon + 1, e));
    }
    if (tops.some((j) => isP(j, '=>'))) return { d: 1, r: [] };   // an arrow the parser did not register: a function of unknown result
    const eq = tops.find((j) => isP(j, '='));
    if (eq !== undefined) return ev(eq + 1, e);
    if (tops.some((j) => toks[j]!.k === 'p' && ASSIGN_OPS.has(toks[j]!.v))) return SHARED_VAL;
    const logical = tops.filter((j) => isP(j, '||') || isP(j, '&&') || isP(j, '??'));
    if (logical.length > 0) {
      const parts: Val[] = [];
      let a = s1;
      for (const j of [...logical, e + 1]) { parts.push(ev(a, j - 1)); a = j + 1; }
      return union(...parts);
    }
    if (tops.some((j) => j > s1 && ((toks[j]!.k === 'p' && BINARY_OPS.has(toks[j]!.v)) || isW(j, 'instanceof') || isW(j, 'in')))) return NONE;
    if (t0.k === 'id' && t0.v === 'class') {
      const body = classBodyOfKeyword.get(s1);
      const p = body === undefined ? undefined : pseudoOfBody.get(body);
      return p === undefined ? SHARED_VAL : { d: totalOf(p), r: [relOf(p)] };
    }
    if (t0.k === 'id' && t0.v === 'function') return { d: 1, r: [] };
    if (s1 === e && (t0.k === 'num' || t0.k === 'str')) return NONE;
    if (t0.k === 'tplo' && match[s1] === e) return NONE;
    if (isP(s1, '/')) return NONE;   // a regex literal (the lexer blanked its body): a new RegExp
    const c = parseChain(s1, e);
    return c.ok ? evChain(c, c.steps.length) : SHARED_VAL;
  }
  const isFresh = (s0: number, e0: number): boolean => ev(s0, e0).d >= 1;
  const chainState = (c: Chain, upto: number): boolean => evChain(c, upto).d >= 1;

  // ---- relations (structural) and stores
  interface Edge { a: Binding; b: Binding; da: number; db: number; ka?: string; kb?: string }
  interface Store { n: Binding; L: number; key?: string; val: () => number; vid: number }
  const edges: Edge[] = [];
  const seeds: Store[] = [];
  const relate = (b: Binding, r: readonly Rel[]): void => {
    for (const x of r) if (!(x.n === b && x.vl === 0 && x.nl === 0)) edges.push({ a: b, b: x.n, da: x.vl, db: x.nl, ka: x.kv, kb: x.kn });
  };
  const addOwn = (b: Binding, k: string): void => { const o = ownKeys.get(b) ?? new Set<string>(); o.add(k); ownKeys.set(b, o); };
  /** A value (relations `value`, depth `val()`) stored `L` levels below the target value (first key `key`). */
  let vids = 0;
  const place = (target: readonly Rel[], L: number, key: string | undefined, value: readonly Rel[], val: () => number): void => {
    const vid = vids++;
    for (const t of target) {
      let pos: number;
      let ka: string | undefined;
      if (t.vl === 0) {
        pos = t.nl + L;
        ka = t.nl === 0 ? key : t.kn;
        if (t.nl === 0 && L === 1 && key !== undefined) addOwn(t.n, key);
      } else if (L > t.vl && !(t.vl === 1 && t.kv !== undefined && key !== undefined && t.kv !== key)) {
        pos = t.nl + L - t.vl;
        ka = t.nl === 0 ? undefined : t.kn;
      } else continue;
      seeds.push({ n: t.n, L: cap(pos), key: ka, val, vid });
      for (const v of value) edges.push({ a: t.n, b: v.n, da: cap(pos + v.vl), db: v.nl, ka, kb: v.kn });
    }
  };
  // Initializers and re-assignments relate a binding to what its value comes from.
  const reassignedRhs = new Map<Binding, (readonly [number, number] | null)[]>();
  for (const b of bindings) {
    if (b.init !== undefined) relate(b, ev(b.init[0], b.init[1]).r);
    if (b.kind === 'function' && b.fn !== undefined) relate(b, fnVal(b.fn).r);
    if (b.kind === 'class') { const p = pseudoOfClassBinding(b); if (p !== undefined) edges.push({ a: b, b: p, da: 0, db: 0 }); }
  }
  for (const w of writes) {
    if (w.s === w.e && T(w.s)?.k === 'id') {
      const b = resolve(toks[w.s]!.v, w.s);
      if (b === undefined || w.rhs === 'primitive') continue;
      const l = reassignedRhs.get(b) ?? [];
      l.push(w.rhs);
      reassignedRhs.set(b, l);
      if (w.rhs !== null) relate(b, ev(w.rhs[0], w.rhs[1]).r);
      continue;
    }
    const [s0, e] = stripExpr(w.s, w.e);
    const c = parseChain(s0, e);
    const last = c.steps[c.steps.length - 1];
    if (!c.ok || last === undefined || last.kind === 'call') continue;
    const obj = evChain(c, c.steps.length - 1);
    const rhs = w.rhs;
    if (rhs === 'primitive') { if (w.op !== 'delete') place(obj.r, 1, last.names[0], [], () => INF); continue; }
    if (rhs === null) { place(obj.r, 1, last.names[0], [], () => 0); continue; }
    place(obj.r, 1, last.names[0], ev(rhs[0], rhs[1]).r, () => ev(rhs[0], rhs[1]).d);
  }
  // Calls that store their arguments into the receiver, and Object.assign into its first argument.
  for (let i = 0; i < n; i++) {
    if (!isP(i, '(') || match[i]! <= i || fnAt.has(i)) continue;
    let ce = i - 1;
    if (isP(ce, '?.')) ce--;
    else if (isP(ce, '>')) { let d = 0; let k = ce; for (; k >= 0; k--) { if (isP(k, '>')) d++; else if (isP(k, '>>')) d += 2; else if (isP(k, '<') && --d <= 0) break; } ce = k - 1; }
    if (!isEnd(ce)) continue;
    const c = parseChain(chainBack(ce), ce);
    if (!c.ok) continue;
    const last = c.steps[c.steps.length - 1];
    const args = argRanges(i);
    const bareKey = last === undefined && c.root.kind === 'id' ? resolve(c.root.name, c.root.at)?.key : undefined;
    const names = last === undefined ? (c.root.kind === 'id' ? [c.root.name, ...(bareKey === undefined ? [] : [bareKey])] : []) : last.kind === 'call' ? [] : last.names;
    if (names.includes('assign') && args.length >= 2) {
      const b = last === undefined && c.root.kind === 'id' ? resolve(c.root.name, c.root.at) : undefined;
      if (!(b !== undefined && (b.kind === 'function' || (b.kind === 'init' && b.fn !== undefined)))) {
        const target = ev(args[0]![0], args[0]![1]).r;
        for (const [x, y] of args.slice(1)) place(target, 1, undefined, readRels(argVal(x, y).r), () => dec(argVal(x, y).d));
      }
    }
    const m = last !== undefined && last.kind !== 'call' ? last.names.find((x) => STORING_METHODS.has(x)) : undefined;
    if (m === undefined) continue;
    const recv = evChain(c, c.steps.length - 1).r;
    // A Map is read as a collection of [key, value] pairs: `get` reads a value (level 1); iteration reads a pair (level
    // 1) and its key (level 2). So `m.set(k, v)` stores v at level 1 and k at level 2: a map keyed by shared strings or
    // objects still hands out its own fresh values (`m.get(k).push(x)`), and `[...m][0][0]` is a key, at level 2.
    if (m === 'set' && args.length >= 2) {
      const [ka, kb] = args[0]!;
      place(recv, 2, undefined, argVal(ka, kb).r, () => argVal(ka, kb).d);
      for (const [x, y] of args.slice(1)) place(recv, 1, undefined, argVal(x, y).r, () => argVal(x, y).d);
      continue;
    }
    const stored = m === 'splice' ? args.slice(2) : m === 'fill' ? args.slice(0, 1) : args;
    for (const [x, y] of stored) place(recv, 1, undefined, argVal(x, y).r, () => argVal(x, y).d);
  }
  // Class fields are stores into the class's `this`.
  for (const f of classFields) {
    const p = pseudoOfBody.get(f.body);
    if (p === undefined) continue;
    const e = exprEnd(f.eq + 1, false);
    place([relOf(p)], 1, f.key, ev(f.eq + 1, e).r, () => ev(f.eq + 1, e).d);
  }
  // Every store, carried along the relations to every node it may land in.
  const storesAt = new Map<Binding, Store[]>();
  {
    const adj = new Map<Binding, Edge[]>();
    for (const ed of edges) for (const x of new Set([ed.a, ed.b])) { const l = adj.get(x) ?? []; l.push(ed); adj.set(x, l); }
    const ids = new Map<Binding, number>(nodes.map((b, i) => [b, i]));
    const seen = new Set<string>();
    const queue: Store[] = [...seeds];
    for (let qi = 0; qi < queue.length; qi++) {
      const q = queue[qi]!;
      const k = `${ids.get(q.n) ?? -1}|${q.L}|${q.key ?? ''}|${q.vid}`;
      if (seen.has(k)) continue;
      seen.add(k);
      const l = storesAt.get(q.n) ?? [];
      l.push(q);
      storesAt.set(q.n, l);
      for (const ed of adj.get(q.n) ?? []) {
        for (const fwd of [true, false]) {
          if (fwd ? ed.a !== q.n : ed.b !== q.n) continue;
          const [da, db, ka, kb, other] = fwd ? [ed.da, ed.db, ed.ka, ed.kb, ed.b] : [ed.db, ed.da, ed.kb, ed.ka, ed.a];
          if (!(da === 0 || (q.L > da && (ka === undefined || q.key === undefined || ka === q.key)))) continue;
          queue.push({ n: other, L: cap(db + (q.L - da)), key: db === 0 ? (da === 0 ? q.key : undefined) : kb, val: q.val, vid: q.vid });
        }
      }
    }
  }

  // The fixpoint. Depths start at Infinity and only fall (each new value is met with the old one), over a finite set of
  // integers and Infinity, so this ends; the guard is belt and braces (if it trips, nothing is fresh).
  for (const b of bindings) {
    if (b.init === undefined) continue;
    const [a, e] = stripExpr(b.init[0], b.init[1]);
    if (isP(a, '{') && match[a] === e) for (const k of literalShape(a).own) addOwn(b, k);
  }
  for (let iter = 0, changed = true; changed; iter++) {
    changed = false;
    if (iter > 500) { for (const b of nodes) genD.set(b, 0); break; }
    for (const fn of fns) {
      let r = generators.has(fn) ? 0 : INF;
      for (const [a, e] of returnsOf(fn)) r = Math.min(r, ev(a, e).d);
      if (r < (fnRet.get(fn) ?? INF)) { fnRet.set(fn, r); changed = true; }
    }
    for (const b of nodes) {
      if (SHARED_KINDS.has(b.kind)) continue;
      let g = INF;
      let rest = INF;
      const kd = new Map<string, number>();
      if (b.init !== undefined) {
        const [a, e] = stripExpr(b.init[0], b.init[1]);
        if (isP(a, '{') && match[a] === e) { const sh = literalShape(a); g = sh.gen; rest = sh.rest; for (const [k, v] of sh.keys) kd.set(k, v); } else g = ev(b.init[0], b.init[1]).d;
      }
      if (rest < (restD.get(b) ?? INF)) { restD.set(b, rest); changed = true; }
      if (b.kind === 'function' && b.fn !== undefined) g = Math.min(g, 1 + (fnRet.get(b.fn) ?? INF));
      for (const rhs of reassignedRhs.get(b) ?? []) g = Math.min(g, rhs === null ? 0 : ev(rhs[0], rhs[1]).d);
      const kc = new Map<string, number>();
      for (const st of storesAt.get(b) ?? []) {
        const v = st.val();
        if (st.key !== undefined) kc.set(st.key, Math.min(kc.get(st.key) ?? INF, st.L - 1 + v));
        else g = Math.min(g, st.L + v);
      }
      if (g < (genD.get(b) ?? INF)) { genD.set(b, g); changed = true; }
      const okd = keyD.get(b) ?? new Map<string, number>();
      // A name the literal lists is recorded even at Infinity (it is not one a spread copied in). The literal is the same
      // every round, so the set of names is fixed after the first.
      for (const [k, v] of kd) if (!okd.has(k) || v < okd.get(k)!) { okd.set(k, v); changed = true; }
      keyD.set(b, okd);
      const okc = keyC.get(b) ?? new Map<string, number>();
      for (const [k, v] of kc) if (v < (okc.get(k) ?? INF)) { okc.set(k, v); changed = true; }
      keyC.set(b, okc);
    }
  }

  const describe = (c: Chain, upto: number): string => {
    const r = c.root;
    if (r.kind === 'id') {
      const rv = idVal(r.name, r.at);
      if (r.name === 'this' || r.name === 'super') return rv.d >= 1 ? `a member of ${r.name}, which holds or may hold a shared value` : `${r.name} outside a class`;
      const b = resolve(r.name, r.at);
      if (b === undefined) return LITERAL_WORDS.has(r.name) ? 'an expression that is not a fresh local' : `the global ${r.name}`;
      if (rv.d >= 1 && c.steps[0]?.kind === 'call') return `a member of the value ${r.name}() returns, which holds or may hold a shared value`;
      if (rv.d >= 1) return `a member of the container ${r.name}, which holds or may hold a shared value`;
      const kinds: Record<BindingKind, string> = {
        import: 'the import binding', param: 'the parameter', catch: 'the caught value', loop: 'the loop variable', pattern: 'the destructured alias',
        init: 'the local alias', noinit: 'the local alias', function: 'the local alias', class: 'the local alias', enum: 'the local alias',
      };
      return `${kinds[b.kind]} ${r.name}${b.kind === 'import' || b.kind === 'param' || b.kind === 'catch' || b.kind === 'loop' ? '' : ' (of a shared value)'}`;
    }
    if (r.kind === 'new') return newVal(r.name, r.at).d >= 1 ? `a member of new ${r.name}(…), which holds or may hold a shared value` : `new ${r.name}(…) (not a plain container or a class of this file)`;
    void upto;
    if (r.kind === 'group') {
      // `(T as X).y`, `(T!).y`, `((T)).y`: describe T.
      const [a, e] = stripExpr(r.open + 1, r.close - 1);
      const inner = parseChain(a, e);
      if (inner.ok && inner.root.kind !== 'group') return describe(inner, inner.steps.length);
    }
    return 'an expression that is not a fresh local';
  };

  return {
    s, toks, n, T, isP, isW, match, parent, isOpen, isExprEnd: isEnd, chainBack, chainFwdEnd, parseChain, chainState, isFresh, resolve, describe, writes, inClass, splitTop, top, fnAt, bindings, assignPatterns, destructuredFrom, patternKeys,
    // For C14–C17.
    exprEnd, skipType, skipEq, fnStartingAt, paramPatterns,
  };
}

/** One violation per (line, rule), sorted. */
function dedupe(v: Violation[]): Violation[] {
  const seen = new Set<string>();
  return v.filter((x) => { const k = `${x.line}|${x.rule}`; if (seen.has(k)) return false; seen.add(k); return true; }).sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule));
}

type Realm = ReturnType<typeof analyzeRealm>;

/**
 * C10 WRITES. Flags every assignment (`=`, compound, logical), increment, decrement, `delete`, destructuring assignment
 * and `for (x of …)` / `for (x in …)` target that is
 *  (i) an identifier no binding of this file declares (a global: `TextDecoder = …`, `encodeURIComponent = …`) or an
 *      import binding;
 *  (ii) a member (`.x`, `?.x`, `['x']`, `[0]`, at any depth) whose object is not fresh: rooted at a global
 *      (`JSON.parse = …`, `Error.prepareStackTrace = …`), an import binding (`z.string = …`), a parameter or `catch` value
 *      (`h.log = …`), a loop variable or destructured name, a local alias of any of these (`const T = TextDecoder; T.x =
 *      1`, chains of any length), `this` outside a class body, or an expression it cannot resolve to a fresh local;
 *      or a member of a local container that holds or may hold a shared value (`const box = { c: crypto };
 *      box.c.getRandomValues = …`, `out.push(s); out[0].x = 1`, a class field `box = { c: s }` and `this.box.c.x = 1`).
 * Writing into what this file created (`out.items = …`, `counts.total += 1`, `let i = 0; i++`, `this.n++` in a class,
 * `box.k = 1` even when box holds a shared value) is allowed. CANNOT SEE: what the header of this section lists (a value
 * handed to another module's function; a METHOD_RESULTS name that is not the built-in; `this` rebound by a library; an
 * inherited member read before an own one is stored; names built at run time).
 */
function realmWrites(file: string, A: Realm): Violation[] {
  const v: Violation[] = [];
  const line = (i: number): number => lineOf(A.s.code, A.toks[i]!.at);
  for (const w of A.writes) {
    let s0 = w.s;
    let e = w.e;
    for (;;) {
      if (A.isP(s0, '(') && A.match[s0] === e) { s0++; e--; continue; }
      const asAt = A.top(s0, e).find((j) => j > s0 && (A.isW(j, 'as') || A.isW(j, 'satisfies')) && A.isExprEnd(j - 1));
      if (asAt !== undefined) { e = asAt - 1; continue; }
      if (e > s0 && A.isP(e, '!')) { e--; continue; }
      break;
    }
    if (s0 > e) continue;
    const t = A.T(s0)!;
    if (s0 === e && t.k === 'id') {
      if (t.v === 'this') continue;
      const b = A.resolve(t.v, s0);
      if (b === undefined) v.push({ file, line: line(w.at), rule: `C10 ${w.op} of the undeclared identifier ${t.v} (a global, or a name this file does not declare)` });
      else if (b.kind === 'import') v.push({ file, line: line(w.at), rule: `C10 ${w.op} of the import binding ${t.v}` });
      continue;
    }
    const c = A.parseChain(s0, e);
    const last = c.steps[c.steps.length - 1];
    if (!c.ok || last === undefined || last.kind === 'call') { v.push({ file, line: line(w.at), rule: `C10 ${w.op} of an expression the scan cannot resolve to a fresh local` }); continue; }
    if (!A.chainState(c, c.steps.length - 1)) v.push({ file, line: line(w.at), rule: `C10 ${w.op} through ${A.describe(c, c.steps.length - 1)}` });
  }
  return v;
}

/**
 * C11 MUTATING CALLS AND ACCESSORS. Flags
 *  - a call of FREEZE_LIKE (`freeze`, `seal`, `preventExtensions`, `assign`; as `Object.x(…)`, through an alias of
 *    Object, or destructured) whose first argument is not fresh (`Object.freeze(TextDecoder)`, `Object.assign(JSON, …)`);
 *  - a call of a MUTATING_METHODS name (`.push(` … `.compile(`, the date setters; `.x?.(`, `['push'](` and optional
 *    chaining included) on an object that is not fresh (`importedList.push(x)`, `LOCAL_ID_RE.compile(…)`,
 *    `view.entries.sort()` on a handle's result, `box.l.push(x)` on a member of a container holding a shared list),
 *    except HANDLE_METHOD_EXEMPTIONS (`h.cache.delete(key)`) and zod's `z.set(schema)` schema factory;
 *  - `.call(`, `.apply(`, `.bind(` whose first argument (the `this` they install) is not fresh;
 *  - `get` / `set` accessor syntax anywhere (object literals, classes, interfaces, type literals), and `accessor` fields.
 * CANNOT SEE: a mutator reached under another name at run time (C5 refuses the computed key that would need), a mutating
 * method a library exposes under a name not on the list, and what the header of this section lists.
 */
function realmCalls(file: string, A: Realm): Violation[] {
  const v: Violation[] = [];
  const line = (i: number): number => lineOf(A.s.code, A.toks[i]!.at);
  for (let i = 0; i < A.n; i++) {
    if (!A.isP(i, '(') || A.match[i]! <= i || A.fnAt.has(i)) continue;
    let ce = i - 1;
    if (A.isP(ce, '?.')) ce--;
    else if (A.isP(ce, '>')) { let d = 0; let k = ce; for (; k >= 0; k--) { if (A.isP(k, '>')) d++; else if (A.isP(k, '>>')) d += 2; else if (A.isP(k, '<') && --d <= 0) break; } ce = k - 1; }
    if (!A.isExprEnd(ce)) continue;
    if (A.T(i + 1)?.k === 'id' && (A.isP(i + 2, ':') || (A.isP(i + 2, '?') && A.isP(i + 3, ':')))) continue;   // a signature `name(x: T)`, not a call
    const c = A.parseChain(A.chainBack(ce), ce);
    if (!c.ok) continue;
    const last = c.steps[c.steps.length - 1];
    const args = A.splitTop(i + 1, A.match[i]! - 1);
    const arg0 = args[0] !== undefined && args[0][0] <= args[0][1] ? args[0] : undefined;
    // A bare call is checked under its own name and, for a destructured binding, under the key it was taken from.
    const bareKey = last === undefined && c.root.kind === 'id' ? A.resolve(c.root.name, c.root.at)?.key : undefined;
    const names = last === undefined ? (c.root.kind === 'id' ? [c.root.name, ...(bareKey === undefined ? [] : [bareKey])] : []) : last.kind === 'call' ? [] : last.names;
    const fl = names.find((m) => FREEZE_LIKE.has(m));
    if (fl !== undefined && arg0 !== undefined) {
      const b = last === undefined && c.root.kind === 'id' ? A.resolve(c.root.name, c.root.at) : undefined;
      const ownHelper = b !== undefined && (b.kind === 'function' || (b.kind === 'init' && b.fn !== undefined));
      if (!ownHelper && !A.isFresh(arg0[0], arg0[1])) v.push({ file, line: line(i), rule: `C11 ${fl}() of a value that is not a fresh local` });
    }
    if (last === undefined || last.kind === 'call') continue;
    const m = names.find((x) => MUTATING_METHODS.has(x));
    if (m !== undefined) {
      const via = c.steps[c.steps.length - 2];
      const rootBinding = c.root.kind === 'id' ? A.resolve(c.root.name, c.root.at) : undefined;
      const exempt = HANDLE_METHOD_EXEMPTIONS.some((x) => x.method === m && via !== undefined && via.kind === 'member' && via.names.includes(x.via))
        || (m === 'set' && c.steps.length === 1 && rootBinding?.kind === 'import' && rootBinding.spec === 'zod');
      if (!exempt && !A.chainState(c, c.steps.length - 1)) v.push({ file, line: line(i), rule: `C11 mutating call .${m}() on ${A.describe(c, c.steps.length - 1)}` });
    }
    const tb = names.find((x) => THIS_BINDERS.has(x));
    if (tb !== undefined && arg0 !== undefined && !A.isFresh(arg0[0], arg0[1])) v.push({ file, line: line(i), rule: `C11 .${tb}() with a this-value that is not a fresh local` });
  }
  for (let i = 0; i < A.n; i++) {
    if ((A.isW(i, 'get') || A.isW(i, 'set')) && !A.isP(i - 1, '.') && !A.isP(i - 1, '?.')) {
      const nx = A.T(i + 1);
      if (nx === undefined) continue;
      let after = -1;
      let name = '';
      if (nx.k === 'id' || nx.k === 'num') { after = i + 2; name = nx.v; } else if (nx.k === 'str') { after = i + 2; name = `'${literalValues(nx.v)[0] ?? ''}'`; } else if (A.isP(i + 1, '[') && A.match[i + 1]! > i) { after = A.match[i + 1]! + 1; name = '[…]'; }
      if (after > 0 && (A.isP(after, '(') || A.isP(after, '<'))) v.push({ file, line: line(i), rule: `C11 accessor syntax (${A.toks[i]!.v} ${name})` });
    }
    if (A.isW(i, 'accessor') && A.T(i + 1)?.k === 'id' && A.inClass(i) && !A.isP(i - 1, '.')) v.push({ file, line: line(i), rule: 'C11 accessor syntax (an accessor field)' });
  }
  return v;
}

/** The value of each string literal and no-substitution template of the file, with the token that holds it. */
function literalStrings(A: Realm): { at: number; values: string[] }[] {
  const out: { at: number; values: string[] }[] = [];
  for (let i = 0; i < A.n; i++) {
    const t = A.toks[i]!;
    if (t.k === 'str') out.push({ at: i, values: literalValues(t.v) });
    else if (t.k === 'tplo' && A.T(i + 1)?.k === 'tplc') out.push({ at: i, values: literalValues(A.s.noComments.slice(t.at + 1, A.toks[i + 1]!.at)) });
  }
  return out;
}

/**
 * C12 UNTRUSTED TEXT (SEC-111). Categories build untrusted-text values; connectors return raw material. Flags the names
 * `untrusted` and `UntrustedText` anywhere in code (a call, a value, a type, a member or a key; escaped spellings decode
 * to the name), a string or quoted key whose value is one of them (`kind: 'untrusted'` builds the shape by hand), and any
 * import (type-only included) of src/core/content or src/gateway/category-kit. CANNOT SEE: the shape assembled at run
 * time (`{ kind: ['un', 'trusted'].join('') }`); the DTO schemas, which reject the shape at run time, are the backstop.
 */
function realmUntrusted(file: string, A: Realm): Violation[] {
  const v: Violation[] = [];
  const line = (i: number): number => lineOf(A.s.code, A.toks[i]!.at);
  for (let i = 0; i < A.n; i++) {
    const t = A.toks[i]!;
    if (t.k === 'id' && UNTRUSTED_TEXT_NAMES.includes(t.v)) v.push({ file, line: line(i), rule: `C12 untrusted-text name ${t.v} (categories build untrusted text, never connectors: SEC-111)` });
  }
  for (const x of literalStrings(A)) {
    const hit = x.values.find((s) => UNTRUSTED_TEXT_NAMES.includes(s));
    if (hit !== undefined) v.push({ file, line: line(x.at), rule: `C12 the string '${hit}' (untrusted text built by hand; SEC-111)` });
  }
  for (const ref of moduleRefsOf(A.s)) {
    if (ref.spec === null || !ref.spec.startsWith('.')) continue;
    const r = resolveSpec(file, ref.spec).replace(/\/index$/, '');
    if (UNTRUSTED_TEXT_MODULES.includes(r)) v.push({ file, line: ref.line, rule: `C12 import of ${r} (it builds untrusted text: categories only, SEC-111)` });
  }
  return v;
}

/**
 * C13 GLOBAL CONFIGURATION. Flags the names on GLOBAL_CONFIG_NAMES anywhere in code or as a string or quoted key (zod's
 * `globalConfig` / `globalRegistry` / `setErrorMap`; V8's `Error.prepareStackTrace` / `stackTraceLimit` /
 * `captureStackTrace`), and `config` reached from the zod import: `z.config(…)`, `z.core.config(…)`, `z['config']`, an
 * alias of `z` (any chain), `const { config } = z`, `import { config } from 'zod'`. CANNOT SEE: the zod object passed to a
 * function as an argument and configured there (`configure(z)` with `function configure(m) { m.config(…) }` is flagged by
 * C10/C11 only if it writes or mutates), and a library's own global configuration under other names.
 */
function realmGlobalConfig(file: string, A: Realm): Violation[] {
  const v: Violation[] = [];
  const line = (i: number): number => lineOf(A.s.code, A.toks[i]!.at);
  for (let i = 0; i < A.n; i++) {
    const t = A.toks[i]!;
    if (t.k === 'id' && GLOBAL_CONFIG_NAMES.includes(t.v)) v.push({ file, line: line(i), rule: `C13 global configuration (${t.v})` });
  }
  for (const x of literalStrings(A)) {
    const hit = x.values.find((s) => GLOBAL_CONFIG_NAMES.includes(s));
    if (hit !== undefined) v.push({ file, line: line(x.at), rule: `C13 global configuration ('${hit}' as a string)` });
  }
  // The zod import and every local taken from it (transitively).
  const zod = new Set(A.bindings.filter((b) => b.kind === 'import' && b.spec === 'zod'));
  for (const b of zod) if (b.imported === 'config') v.push({ file, line: line(b.at), rule: 'C13 global configuration (config imported from zod)' });
  const rootOf = (r: readonly [number, number]): ReturnType<Realm['resolve']> => {
    let j = r[0];
    while (A.isW(j, 'await') || A.isP(j, '(')) j++;
    const t = A.T(j);
    return t?.k === 'id' ? A.resolve(t.v, j) : undefined;
  };
  for (let changed = true; changed;) {
    changed = false;
    for (const b of A.bindings) {
      if (zod.has(b) || b.from === undefined) continue;
      const r = rootOf(b.from);
      if (r !== undefined && zod.has(r)) { zod.add(b); changed = true; }
    }
  }
  for (let i = 0; i < A.n; i++) {
    const t = A.toks[i]!;
    if (t.k !== 'id' || A.isP(i - 1, '.') || A.isP(i - 1, '?.')) continue;
    const b = A.resolve(t.v, i);
    if (b === undefined || !zod.has(b)) continue;
    const c = A.parseChain(i, A.chainFwdEnd(i));
    if (c.steps.some((st) => st.kind !== 'call' && st.names.includes('config'))) v.push({ file, line: line(i), rule: `C13 global configuration (.config on the zod import ${t.v})` });
  }
  for (const p of [...A.destructuredFrom, ...A.assignPatterns]) {
    const r = rootOf(p.from);
    if (r !== undefined && zod.has(r) && A.patternKeys(p.open).includes('config')) v.push({ file, line: line(p.open), rule: 'C13 global configuration (config destructured from the zod import)' });
  }
  return v;
}

/**
 * C10–C13 for one file (files outside src/connectors/ are not subject to them). Kept apart from connectorRules (C0–C9) so
 * the older rules' self-checks, which use free identifiers in one-line fragments, keep their meaning; connectorRulesAll is
 * both, and is what the real tree, the model connector and the realistic sample are held to.
 */
export function connectorRealmRules(file: string, src: string): Violation[] {
  if (!file.startsWith(CONNECTOR_DIR)) return [];
  const A = analyzeRealm(src);
  return dedupe([...realmWrites(file, A), ...realmCalls(file, A), ...realmUntrusted(file, A), ...realmGlobalConfig(file, A)]);
}

/** C0–C17 for one file (C14–C17: connectorStateRules, at the end of this file). */
export function connectorRulesAll(file: string, src: string, safe: ReadonlySet<string> = SAFE_PROTOCOLS): Violation[] {
  return dedupe([...connectorRules(file, src, safe), ...connectorRealmRules(file, src), ...connectorStateRules(file, src)]);
}

/**
 * Everything rule C1 lets a connector VALUE-import from outside src/connectors/, derived from C1's own tables: the
 * CONNECTOR_VALUE_MODULES and the connector-safe protocol modules of `files` (paths without `.ts`, sorted). The
 * frozen-exports test walks exactly this set.
 */
export function connectorValueImportable(files: ReadonlyMap<string, string> = SRC_FILES): string[] {
  return [...new Set([...CONNECTOR_VALUE_MODULES, ...(files === SRC_FILES ? SAFE_PROTOCOLS : connectorSafeProtocols(files))])].sort();
}

// ---------------------------------------------------------------------------------------------
// Connector rules C14–C17, added with the first real connector (src/connectors/imap, src/connectors/icloud-mail) after an
// independent review showed that C0–C13 accept a connector that keeps state between calls (a module-level `let`, a
// module-level Map or WeakMap filled inside `create`), schedules work after its method returned (`setTimeout`,
// `queueMicrotask`), creates an accessor through a descriptor map (`Object.create(null, { x: { get() {…} } })`) or writes
// into a shared built-in through `super` (`Object.assign(super.push, …)`). The DESIGN is that a connector keeps no state
// between calls, schedules nothing beyond the call and creates no accessors; the handles refusing use after the call ends
// are the first line of defence, these rules the second. Additive: analyzeRealm gained an optional `moduleShared` flag (off
// for C10–C13), records parameter patterns and returns more of its helpers; connectorRulesAll is now C0–C17.

/** C14: the kit functions whose call may stand at module scope (they build the connector's frozen definition). */
export const KIT_DEFINERS: readonly string[] = ['defineConnector', 'defineConnectorDecl'];
/**
 * C14: the members of the zod namespace (`z.x(…)`, or `x(…)` imported by name) that a module-scope schema may start from:
 * each returns a NEW schema and nothing else (pinned against the installed zod in connector-rules.test.ts). Left out on
 * purpose, with the reason: `registry` and `globalRegistry` (a registry is storage), `config` and `locales` (global
 * configuration), `core` and `util` (they reach both), `lazy` (zod caches the thunk's result for the life of the process, so
 * what the thunk creates, and the closures it returns, are shared by every call: the one callback zod runs once), `function`
 * and `instanceof` (they wrap a function or a class, and nothing a connector's data needs), `check` / `meta` / `describe` as
 * factories (they register), `codec` and `invertCodec` (nothing needs them), the parse, encode and JSON-schema functions
 * (their results are values, not schemas), `clone`, `memoizer`, `compile` and the rest of zod's helper exports.
 */
export const ZOD_SCHEMA_FACTORIES: readonly string[] = [
  'string', 'number', 'boolean', 'bigint', 'date', 'undefined', 'null', 'any', 'unknown', 'never', 'void', 'nan',
  'int', 'int32', 'uint32', 'float32', 'float64', 'int64', 'uint64',
  'literal', 'enum', 'nativeEnum', 'object', 'strictObject', 'looseObject', 'array', 'tuple', 'union', 'xor', 'discriminatedUnion',
  'intersection', 'record', 'partialRecord', 'looseRecord', 'map', 'set',
  'optional', 'exactOptional', 'nullable', 'nullish', 'nonoptional', 'prefault', 'catch', 'readonly', 'pipe', 'preprocess', 'custom',
  'templateLiteral', 'keyof', 'stringbool', 'json',
  'email', 'guid', 'uuid', 'uuidv4', 'uuidv6', 'uuidv7', 'url', 'httpUrl', 'emoji', 'nanoid', 'cuid', 'cuid2', 'ulid', 'xid', 'ksuid',
  'ipv4', 'ipv6', 'mac', 'cidrv4', 'cidrv6', 'base64', 'base64url', 'e164', 'jwt', 'hostname', 'hex', 'hash', 'creditCard', 'iban', 'currencyCode',
];
/** C14: the namespaces of the zod namespace that hold only schema builders (`z.iso.date()`, `z.coerce.number()`), with their members. */
export const ZOD_SCHEMA_NAMESPACES: Readonly<Record<string, readonly string[]>> = {
  iso: ['date', 'time', 'datetime', 'duration'],
  coerce: ['string', 'number', 'boolean', 'bigint', 'date'],
};
/**
 * C14: the methods a module-scope schema may be chained with: each returns a NEW schema (or the same one). Left out, with the
 * reason: `parse`, `safeParse`, `decode`, `encode` and their async forms, `toJSONSchema`, `validate` and `spa` (they return a
 * VALUE: `z.object({…}).parse(x)` at module scope would hold an object), `meta` and `register` (they write into a zod registry
 * that outlives the call; `meta(data)` keeps the object for good, and is refused anywhere), `clone`, `check` and `with` (they
 * take check objects, whose factories are not on the list), `apply` (it calls a function at module load), the properties
 * (`shape`, `def`, `element`, …: not calls). `describe` is on the list for a primitive argument only (a string is immutable).
 */
export const ZOD_SCHEMA_METHODS: readonly string[] = [
  'optional', 'exactOptional', 'nonoptional', 'nullable', 'nullish', 'default', 'prefault', 'catch', 'array', 'or', 'and', 'pipe', 'transform', 'refine',
  'superRefine', 'overwrite', 'readonly', 'brand', 'describe',
  'regex', 'includes', 'startsWith', 'endsWith', 'min', 'max', 'length', 'nonempty', 'lowercase', 'uppercase', 'trim', 'normalize', 'toLowerCase',
  'toUpperCase', 'slugify',
  'int', 'positive', 'negative', 'nonnegative', 'nonpositive', 'gt', 'gte', 'lt', 'lte', 'multipleOf', 'step', 'finite', 'safe', 'size',
  'strict', 'strip', 'passthrough', 'loose', 'catchall', 'extend', 'safeExtend', 'pick', 'omit', 'partial', 'required', 'merge', 'keyof',
];
/** C14: names of zod's registries and registry-writing metadata, refused anywhere in a connector (`registry`; `meta` called with an argument). */
export const ZOD_REGISTRY_NAMES: readonly string[] = ['registry', 'meta'];
/** C15: what schedules work for later, delivers it later, or observes collection (`scheduler` is C2's). */
export const SCHEDULING_NAMES: readonly string[] = [
  'setTimeout', 'setInterval', 'setImmediate', 'clearTimeout', 'clearInterval', 'clearImmediate', 'queueMicrotask', 'WeakRef', 'FinalizationRegistry',
  'MessageChannel', 'MessagePort', 'addEventListener', 'removeEventListener', 'AbortSignal', 'Atomics', 'waitUntil',
];
const C14_ALLOWED = 'a primitive, a function, a zod schema or a kit definition';

/**
 * C14 NO MODULE-SCOPE STATE. Intent: a connector keeps nothing from one call to the next, so its module scope holds only
 * immutable things and nothing writes into them. Flags
 *  - `let` / `var` at module scope, and every module-scope statement that is not a declaration (an expression statement, a
 *    block, a loop, an `if`, a label, a `namespace`, a decorator, …: code that runs once at module load). Allowed at module
 *    scope: imports, re-exports, type-level declarations (`type`, `interface`, `declare`, `enum`), function declarations,
 *    `const`, and `export default` of what a `const` may hold;
 *  - a module-scope `const` (or `export default`) whose initializer is not immutable by construction. Allowed: a primitive
 *    (a number, a string, a template without substitutions, true / false / null / undefined, or an operator expression
 *    with a primitive result and no call in it), a function or arrow expression, a call chain on the zod import that BUILDS
 *    A SCHEMA (below), and a call of a KIT_DEFINERS function. Refused: array and object literals (`as const` is a type,
 *    not a freeze), `new`, regular-expression literals (`lastIndex` is state), templates with substitutions, aliases,
 *    destructuring, and every other call (`Object.freeze({…})` included);
 *  - a zod call that is not a schema build, at module scope and in the arguments of a module-scope zod or definer call: the
 *    path from the import must be a factory of ZOD_SCHEMA_FACTORIES (or `iso.x` / `coerce.x` of ZOD_SCHEMA_NAMESPACES), a
 *    call, and then methods of ZOD_SCHEMA_METHODS each followed by a call, however the import is spelled (`z`, a default or
 *    namespace import, a member imported by name, `z['string']`). So `z.registry()`, `z.config`, `z.lazy`, `z.locales.en()`,
 *    `.parse(…)`, `.meta(…)`, `.register(…)`, `.shape` and the like are refused at module scope (the lists say why each is
 *    left out); `describe` takes primitive arguments only;
 *  - `registry` in any spelling (the name, `z['registry']`, a destructured or imported `registry`) and `meta(…)` called
 *    with an argument, anywhere in the file: zod's registries keep what is put into them for the life of the process
 *    (C13 refuses globalRegistry and config, C11 `register`, `add` and `clear` on a value that is not fresh);
 *  - in the arguments of those zod and definer calls (evaluated at module load): `new`, a regular-expression literal, a
 *    template with substitutions, a tagged template, `await` / `yield`, an assignment, update or delete, and every call
 *    except zod's schema builders and, as a direct argument of a definer, a FACTORY: a function of this file, or of the connector's own or
 *    base directory, whose result the kit reads once (`defineConnector(decl, imapMailImpl(decl.baseCapabilities))`). A
 *    factory of this file must be one `return` of an object literal whose members are functions, methods or names, and
 *    must have no parameter default: anything else it declares or creates would be captured by the closures it returns
 *    and shared by every call;
 *  - an assignment to a module-scope binding (`function saved() {}` and later `saved = () => h`), and every write,
 *    update, delete, mutating call, freeze, assign or this-binding THROUGH a module-scope binding, also through aliases,
 *    containers and functions that return it: C10 and C11 run again with every module-scope binding read as shared
 *    (`store.saved = h`, `const g = store; g.x = h`, `[store][0].x = h`, `get().x = h` with `get` returning `store`).
 * CANNOT SEE: a factory imported from another file (of the connector's own or base directory) is checked only where that
 * file itself calls it at module load (src/connectors/imap/index.ts does, for the factory icloud-mail imports); state kept
 * in another module's objects (the kit's and the protocol modules' exports are frozen: connector-exports.test.ts); and
 * what the C10–C13 header lists for writes. Of zod: `meta` reached without being called (`const m = z.string().meta;
 * m.call(…)`: the object it stores can only be read back through the schema it came with, so this leaks, it does not
 * persist data); a zod member used inside a method (only module scope is held to the allowlists: a per-call
 * `z.string().parse(x)` is ordinary use); the zod namespace enumerated through `z.core` or picked apart by a name assembled
 * at run time (C5 refuses the computed key); and a callback that creates its own mutable state per call (it is per call:
 * that is the design). The name `registry` is refused for ANY identifier, a local or a property included.
 */
function realmModuleState(file: string, A: Realm, S: Realm): Violation[] {
  const v: Violation[] = [];
  const { toks, n, T, isP, isW, match } = A;
  const line = (i: number): number => lineOf(A.s.code, toks[Math.min(i, n - 1)]!.at);
  const flag = (i: number, what: string): void => { v.push({ file, line: line(i), rule: `C14 ${what}` }); };
  const dir = /^src\/connectors\/([^/]+)\//.exec(file)?.[1];
  const base = dir === undefined ? undefined : CONNECTOR_BASES.get(dir);
  const atModuleScope = (b: Binding): boolean => b.a === 0 && b.b === n - 1;
  const rootOf = (c: Chain): Binding | undefined => (c.root.kind === 'id' ? A.resolve(c.root.name, c.root.at) : undefined);
  const isZod = (b: Binding | undefined): boolean => b !== undefined && b.kind === 'import' && b.spec === 'zod';
  const isDefiner = (b: Binding | undefined): boolean => b !== undefined && b.kind === 'import' && (b.spec ?? '').startsWith('.')
    && resolveSpec(file, b.spec ?? '') === 'src/gateway/kit' && KIT_DEFINERS.includes(b.imported ?? '');
  const isFactory = (b: Binding | undefined): boolean => {
    if (b === undefined || !atModuleScope(b)) return false;
    if (b.kind === 'function' || (b.kind === 'init' && b.fn !== undefined)) return true;
    if (b.kind !== 'import' || !(b.spec ?? '').startsWith('.') || dir === undefined) return false;
    const r = resolveSpec(file, b.spec ?? '');
    return [dir, base].some((d) => d !== undefined && r.startsWith(`src/connectors/${d}/`));
  };

  /** [a, e] without wrapping parentheses, `as` / `satisfies` casts and a trailing `!`. */
  const strip = (a0: number, e0: number): [number, number] => {
    let a = a0;
    let e = e0;
    for (;;) {
      if (a > e) return [a, e];
      if (isP(a, '(') && match[a] === e) { a++; e--; continue; }
      const asAt = A.top(a, e).find((j) => j > a && (isW(j, 'as') || isW(j, 'satisfies')) && (A.isExprEnd(j - 1) || isP(j - 1, '}')));
      if (asAt !== undefined) { e = asAt - 1; continue; }
      if (e > a && isP(e, '!')) { e--; continue; }
      return [a, e];
    }
  };
  const isRegexStart = (j: number, a: number): boolean => isP(j, '/') && (j === a || !A.isExprEnd(j - 1));
  /** No call, `new`, literal of an object, array or regex, template substitution, function, assignment or update in [a, e]. */
  const callFree = (a: number, e: number): boolean => {
    for (let j = a; j <= e; j++) {
      const t = toks[j]!;
      const member = isP(j - 1, '.') || isP(j - 1, '?.');
      if (t.k === 'id') { if (!member && ['new', 'function', 'class', 'await', 'yield', 'import', 'delete', 'async', 'super'].includes(t.v)) return false; continue; }
      if (t.k === 'num' || t.k === 'str') continue;
      if (t.k === 'tplo') { if (match[j] !== j + 1 || (j > a && A.isExprEnd(j - 1))) return false; j++; continue; }
      if (t.k !== 'p') return false;
      if (t.v === '(') { if (j > a && (A.isExprEnd(j - 1) || isP(j - 1, '?.'))) return false; continue; }
      if (t.v === ')' || t.v === '.' || t.v === '!') continue;
      if (t.v === '?.') { if (isP(j + 1, '(') || isP(j + 1, '[')) return false; continue; }
      if (isRegexStart(j, a)) return false;
      if (BINARY_OPS.has(t.v) || ['~', '&&', '||', '??', '?', ':'].includes(t.v)) continue;
      return false;
    }
    return true;
  };
  /** An expression whose value is a primitive by construction. */
  const isPrim = (a0: number, e0: number): boolean => {
    const [a, e] = strip(a0, e0);
    if (a > e) return false;
    const t = toks[a]!;
    if (a === e) return t.k === 'num' || t.k === 'str' || (t.k === 'id' && LITERAL_WORDS.has(t.v));
    if (t.k === 'tplo' && match[a] === e) return e === a + 1;
    if (!callFree(a, e)) return false;
    const tops = A.top(a, e);
    const q = tops.find((j) => isP(j, '?'));
    if (q !== undefined) {
      let d = 0;
      const colon = tops.find((j) => { if (j <= q) return false; if (isP(j, '?')) d++; else if (isP(j, ':')) { if (d === 0) return true; d--; } return false; });
      return colon !== undefined && isPrim(q + 1, colon - 1) && isPrim(colon + 1, e);
    }
    const logical = tops.filter((j) => isP(j, '||') || isP(j, '&&') || isP(j, '??'));
    if (logical.length > 0) {
      let s0 = a;
      for (const j of [...logical, e + 1]) { if (!isPrim(s0, j - 1)) return false; s0 = j + 1; }
      return true;
    }
    if (tops.some((j) => j > a && ((toks[j]!.k === 'p' && BINARY_OPS.has(toks[j]!.v)) || isW(j, 'instanceof') || isW(j, 'in')))) return true;
    return (t.k === 'p' && ['!', '~', '+', '-'].includes(t.v)) || (t.k === 'id' && (t.v === 'typeof' || t.v === 'void'));
  };
  /** The callee of the call whose `(` is at `open`, or null when the `(` does not make a call. */
  const callAt = (open: number): Chain | 'unknown' | null => {
    let ce = open - 1;
    if (isP(ce, '?.')) ce--;
    else if (isP(ce, '>')) { let d = 0; let k = ce; for (; k >= 0; k--) { if (isP(k, '>')) d++; else if (isP(k, '>>')) d += 2; else if (isP(k, '<') && --d <= 0) break; } ce = k - 1; }
    if (ce < 0 || !A.isExprEnd(ce)) return null;
    const c = A.parseChain(A.chainBack(ce), ce);
    return c.ok ? c : 'unknown';
  };
  const chainText = (c: Chain | 'unknown'): string => {
    if (c === 'unknown' || c.root.kind !== 'id') return '';
    return ` of ${[c.root.name, ...c.steps.filter((s) => s.kind === 'member').map((s) => s.names[0] ?? '')].join('.')}`;
  };
  /**
   * Why the chain `c`, rooted at the zod import, is not a call that builds a schema, or null. Read as a path: the root (a
   * namespace import, or the zod member an import by name brought in) and the member names and calls after it must run
   * factory [call] (method call)*, where the factory is on ZOD_SCHEMA_FACTORIES (or `iso.x` / `coerce.x` of
   * ZOD_SCHEMA_NAMESPACES) and every method is on ZOD_SCHEMA_METHODS. `complete`: the chain ends in a call (a whole
   * initializer); otherwise it is the callee of a call (a member is the last step) and may stop after a name.
   */
  const zodChainProblem = (c: Chain, complete: boolean): string | null => {
    const b = rootOf(c);
    if (b === undefined) return 'not rooted at the zod import';
    const path: (string | null)[] = [];   // a name, null for a call, '' for a name the scan cannot read
    if (!['z', 'default', '*'].includes(b.imported ?? '')) path.push(b.imported ?? '');
    for (const s of c.steps) path.push(s.kind === 'call' ? null : s.names.length === 1 && s.names[0] !== '' ? s.names[0]! : '');
    let i = 0;
    const name = (k: number): string | null | undefined => path[k];
    const first = name(i++);
    if (first === undefined || first === null) return 'a call of the zod import itself';
    if (first === '') return 'a zod member the scan cannot read';
    if (Object.hasOwn(ZOD_SCHEMA_NAMESPACES, first)) {
      const second = name(i++);
      if (second === undefined || second === null || second === '' || !ZOD_SCHEMA_NAMESPACES[first]!.includes(second)) return `the zod member ${first}.${second ?? ''} is not a schema builder`;
    } else if (!ZOD_SCHEMA_FACTORIES.includes(first)) return `the zod member ${first} does not build a schema (registries, configuration, lazy schemas, parsing and helper functions are not allowed at module scope)`;
    let last = first;
    for (;;) {
      // A call comes after each name (or the chain ends: allowed for a callee only).
      if (i >= path.length) return complete ? 'a chain that does not end in a call' : null;
      if (name(i) !== null) return `a zod member (${last}) read without being called`;
      i++;
      if (i >= path.length) return null;
      const m = name(i++);
      if (m === undefined || m === null || m === '' || !ZOD_SCHEMA_METHODS.includes(m)) return `the schema method ${m ?? ''} does not return a schema (parse, meta, register, clone and the properties are not allowed at module scope)`;
      last = m;
    }
  };
  /** The first thing in [a, e] that runs code or creates a mutable object at module load (function bodies are skipped). */
  const loadProblem = (a: number, e: number): { at: number; what: string } | null => {
    for (let j = a; j <= e; j++) {
      const fn = A.fnAt.get(j);
      if (fn !== undefined) { j = fn.body?.[1] ?? fn.expr![1]; continue; }
      const t = toks[j]!;
      const member = isP(j - 1, '.') || isP(j - 1, '?.');
      if (t.k === 'id') {
        if (member) continue;
        if (t.v === 'new') return { at: j, what: 'a new expression' };
        if (t.v === 'await' || t.v === 'yield') return { at: j, what: `${t.v}` };
        if (t.v === 'delete') return { at: j, what: 'a delete' };
        continue;
      }
      if (t.k === 'tplo') { if (j > a && A.isExprEnd(j - 1)) return { at: j, what: 'a tagged template (a call)' }; continue; }
      if (t.k !== 'p') continue;
      if (t.v === '${') return { at: j, what: 'a template with substitutions' };
      if (t.v === '++' || t.v === '--') return { at: j, what: 'an update (++ / --)' };
      if (ASSIGN_OPS.has(t.v) && !A.skipEq.has(j)) return { at: j, what: 'an assignment' };
      if (isRegexStart(j, a)) return { at: j, what: 'a regular-expression literal' };
      if (t.v === '(' && j > a) {
        const c = callAt(j);
        if (c !== null && (c === 'unknown' || !isZod(rootOf(c)))) return { at: j, what: `a call${chainText(c)}` };
        if (c !== null) {
          // A zod call must build a schema: the path from the import to this call is on the allowlists.
          const zp = zodChainProblem(c, false);
          if (zp !== null) return { at: j, what: `a zod call that does not build a schema (${zp})` };
          const lastStep = c.steps[c.steps.length - 1];
          const lastName = lastStep !== undefined && lastStep.kind !== 'call' ? lastStep.names[0] : undefined;
          if (lastName === 'describe') {
            const bad = A.splitTop(j + 1, match[j]! - 1).find(([p, q]) => p <= q && !isPrim(p, q));
            if (bad !== undefined) return { at: bad[0], what: 'a zod describe() with an argument that is not a primitive (the description is kept in zod\'s registry)' };
          }
          if (lastName === 'default' || lastName === 'prefault' || lastName === 'catch') {
            // zod keeps a default VALUE and hands out copies that share what is nested in it (`.default({ a: [] })`: every parse's `a` is one array)
            // (a primitive literal or expression, a function, or the name of a module-scope const that is one)
            const named = (x: number, y: number): boolean => {
              const b = x === y && T(x)?.k === 'id' ? A.resolve(toks[x]!.v, x) : undefined;
              return b !== undefined && b.kind !== 'import' && atModuleScope(b) && (b.fn !== undefined || (b.init !== undefined && (A.fnStartingAt(b.init[0], b.init[1]) !== undefined || isPrim(b.init[0], b.init[1]))));
            };
            const bad = A.splitTop(j + 1, match[j]! - 1).find(([p, q]) => { const [x, y] = strip(p, q); return x <= y && A.fnStartingAt(x, y) === undefined && !isPrim(x, y) && !named(x, y) && loadProblem(x, y) === null; });   // (a call or `new` inside it is reported as itself)
            if (bad !== undefined) return { at: bad[0], what: `a zod ${lastName}() value that is not a primitive or a function (zod keeps it and every parse shares what is nested in it: pass a function that builds it)` };
          }
        }
      }
    }
    return null;
  };
  /** Why a factory of this file (called at module load) is not one return of an object of functions and names, or null. */
  const factoryProblem = (fn: Fn): string | null => {
    if (fn.close > fn.open && A.top(fn.open + 1, fn.close - 1).some((j) => isP(j, '='))) return 'has a parameter default';
    let r: readonly [number, number];
    if (fn.expr !== undefined) r = fn.expr;
    else {
      const [b0, b1] = fn.body!;
      if (!isW(b0 + 1, 'return')) return 'does more than return an object';
      const e = A.exprEnd(b0 + 2, false);
      const k = isP(e + 1, ';') ? e + 2 : e + 1;
      if (k !== b1) return 'does more than return an object';
      r = [b0 + 2, e];
    }
    const [a, e] = strip(r[0], r[1]);
    if (!(isP(a, '{') && match[a] === e)) return 'does not return an object literal';
    for (const [x, y] of A.splitTop(a + 1, e - 1)) {
      if (x > y) continue;
      if (x === y && T(x)?.k === 'id') continue;
      const colon = A.top(x, y).find((j) => isP(j, ':'));
      if (colon === x + 1 && (T(x)?.k === 'id' || T(x)?.k === 'str')) {
        const [va, ve] = strip(colon + 1, y);
        if (A.fnStartingAt(va, ve) !== undefined || (va <= ve && callFree(va, ve))) continue;
      }
      let k = x;
      while (k < y && (isW(k, 'async') || isP(k, '*'))) k++;
      const m = A.fnAt.get(k + 1);
      if ((T(k)?.k === 'id' || T(k)?.k === 'str') && m !== undefined && (m.body?.[1] ?? m.expr?.[1]) === y) continue;
      return 'returns an object with a member that is not a function, a method or a name';
    }
    return null;
  };
  const describeInit = (a: number, e: number): string => {
    const t = toks[a]!;
    if (isP(a, '[')) return 'an array literal';
    if (isP(a, '{')) return 'an object literal';
    if (isW(a, 'new')) return 'a new expression';
    if (isW(a, 'class')) return 'a class expression';
    if (isW(a, 'await')) return 'an await';
    if (isRegexStart(a, a)) return 'a regular-expression literal';
    if (t.k === 'tplo' && match[a] === e) return 'a template with substitutions';
    const c = A.parseChain(a, e);
    if (c.ok && c.steps.some((s) => s.kind === 'call')) return `a call${chainText(c)}`;
    if (c.ok) return 'an alias of another value';
    return 'an expression that is not immutable by construction';
  };
  /** A module-scope `const` initializer (or `export default` expression) [a0, e0], declared at token `at`. */
  const checkInit = (name: string, at: number, a0: number, e0: number): void => {
    const [a, e] = strip(a0, e0);
    if (a > e || A.fnStartingAt(a, e) !== undefined || isPrim(a, e)) return;
    const c = A.parseChain(a, e);
    const b = c.ok ? rootOf(c) : undefined;
    if (c.ok && c.steps.length > 0 && isZod(b)) {
      const zp = zodChainProblem(c, true);
      if (zp !== null) { flag(at, `module-scope const ${name} bound to a zod call that does not build a schema: ${zp} (allowed: the schema builders of ZOD_SCHEMA_FACTORIES and the methods of ZOD_SCHEMA_METHODS)`); return; }
      const p = loadProblem(a, e);
      if (p !== null) flag(p.at, `${p.what} evaluated at module load (in the zod schema ${name})`);
      return;
    }
    const call = c.steps[0];
    if (c.ok && c.steps.length === 1 && call !== undefined && call.kind === 'call' && call.open !== undefined && isDefiner(b)) {
      for (const [x0, y0] of A.splitTop(call.open + 1, match[call.open]! - 1)) {
        const [x, y] = strip(x0, y0);
        if (x > y) continue;
        const fc = A.parseChain(x, y);
        const fcall = fc.steps[0];
        const fb = fc.ok && fc.steps.length === 1 && fcall?.kind === 'call' ? rootOf(fc) : undefined;
        if (fb !== undefined && fcall?.open !== undefined && isFactory(fb)) {
          const fp = fb.kind === 'import' ? null : factoryProblem(fb.fn!);
          if (fp !== null) flag(x, `${fb.name}() is called at module load and ${fp} (a factory's own locals and statements run once and would be shared by every call: it may only return an object of functions)`);
          const p = loadProblem(fcall.open + 1, match[fcall.open]! - 1);
          if (p !== null) flag(p.at, `${p.what} evaluated at module load (in the arguments of ${fb.name})`);
          continue;
        }
        const p = loadProblem(x, y);
        if (p !== null) flag(p.at, `${p.what} evaluated at module load (in the arguments of ${c.root.kind === 'id' ? c.root.name : 'a kit definer'})`);
      }
      return;
    }
    flag(at, `module-scope const ${name} bound to ${describeInit(a, e)}: module scope keeps no state between calls (allowed: ${C14_ALLOWED})`);
  };

  // The module-scope statements.
  const TYPE_CONTINUES = new Set(['|', '&', '=', ':', '?', '<', ',', '=>', '.', 'extends', 'keyof', 'typeof', 'readonly', 'infer', 'is', 'in', 'as', 'unique']);
  /** The last token of a type-level statement that starts at `s0`: a top-level `;`, or before a line that starts a new statement. */
  const typeEnd = (s0: number): number => {
    let last = s0;
    for (let j = s0 + 1; j < n; j++) {
      if (isP(j, ';')) return j;
      const t = toks[j]!;
      const prev = toks[j - 1]!;
      if (t.nl && !TYPE_CONTINUES.has(prev.v) && !(t.k === 'id' && TYPE_CONTINUES.has(t.v)) && (t.k !== 'p' || ['(', '[', '{', '@', '!', '~', '++', '--', '+', '-', '/', '...'].includes(t.v))) return last;
      last = A.isOpen(j) ? match[j]! : j;
      j = last;
    }
    return n - 1;
  };
  /** The body's `}` of an interface, enum, class or namespace whose header starts at `s0` (a `{` inside `<…>` is a type). */
  const braceEnd = (s0: number): number => {
    let angle = 0;
    for (let j = s0; j < n; j++) {
      if (isP(j, '<')) angle++;
      else if (isP(j, '>') || isP(j, '>>') || isP(j, '>>>')) angle = Math.max(0, angle - toks[j]!.v.length);
      else if (isP(j, '{') && angle === 0) return match[j]! >= j ? match[j]! : n - 1;
      else if (isP(j, ';') && angle === 0) return j;
      if (A.isOpen(j)) j = match[j]!;
    }
    return n - 1;
  };
  const functionEnd = (s0: number): number => {
    for (let j = s0; j < n; j++) {
      const fn = A.fnAt.get(j);
      if (fn !== undefined && isP(j, '(')) return fn.body?.[1] ?? fn.expr![1];
      if (isP(j, ';') || isP(j, '{')) break;
      if (A.isOpen(j)) j = match[j]!;
    }
    return typeEnd(s0);   // an overload signature
  };
  const importEnd = (s0: number): number => {
    let e = n - 1;
    for (let k = s0 + 1; k < n; k++) {
      if (T(k)?.k === 'str' && (isW(k - 1, 'from') || isW(k - 1, 'import'))) { e = k; break; }
      if (isP(k, ';')) return k;
      if (isW(k, 'require') && isP(k + 1, '(')) { e = match[k + 1]!; break; }
      if (A.isOpen(k)) k = match[k]!;
    }
    if ((isW(e + 1, 'with') || isW(e + 1, 'assert')) && isP(e + 2, '{')) e = match[e + 2]!;
    return isP(e + 1, ';') ? e + 1 : e;
  };
  /** `const` / `let` / `var` at `kw`: checks each declarator; returns the statement's last token. */
  const declarationEnd = (kw: number): number => {
    const kind = toks[kw]!.v;
    if (kind !== 'const') flag(kw, `module-scope ${kind}: a binding that can change keeps state between calls (use const, bound to ${C14_ALLOWED})`);
    let j = kw + 1;
    for (;;) {
      let name = '';
      if (isP(j, '{') || isP(j, '[')) {
        if (kind === 'const') flag(j, `module-scope destructuring: bind each name to ${C14_ALLOWED}`);
        j = match[j]! + 1;
      } else if (T(j)?.k === 'id') { name = toks[j]!.v; j++; } else return j - 1;
      if (isP(j, '!')) j++;
      if (isP(j, ':')) j = A.skipType(j + 1, false);
      if (isP(j, '=')) {
        const a = j + 1;
        const e = A.exprEnd(a, true);
        if (kind === 'const' && name !== '') checkInit(name, a, a, e);
        j = e + 1;
      }
      if (isP(j, ',')) { j++; continue; }
      return isP(j, ';') ? j : j - 1;
    }
  };
  const STATEMENT = 'module-scope statement: code that runs once at module load (only imports, types, functions and constants may stand at module scope)';
  /** The statement that starts at `i` (after any `export`): checked; returns its last token. */
  const statement = (i: number): number => {
    const t = toks[i]!;
    const w = t.k === 'id' ? t.v : '';
    if (isP(i, ';')) return i;
    if (w === 'import' && !isP(i + 1, '(') && !isP(i + 1, '.')) return importEnd(i);
    if (w === 'export') {
      const j = i + 1;
      if (isP(j, '{') || (isW(j, 'type') && isP(j + 1, '{'))) {
        let e = isP(j, '{') ? match[j]! : match[j + 1]!;
        if (isW(e + 1, 'from') && T(e + 2)?.k === 'str') e += 2;
        return isP(e + 1, ';') ? e + 1 : e;
      }
      if (isP(j, '*') || (isW(j, 'type') && isP(j + 1, '*'))) return importEnd(j);
      if (isW(j, 'as') || isW(j, 'import')) return isW(j, 'import') ? importEnd(j) : typeEnd(j);
      if (isP(j, '=') || isW(j, 'default')) {
        const a = j + 1;
        if (isW(a, 'function') || (isW(a, 'async') && isW(a + 1, 'function')) || isW(a, 'class') || isW(a, 'abstract') || isW(a, 'interface')) return statement(a);
        const e = A.exprEnd(a, false);
        checkInit(isP(j, '=') ? 'export =' : 'default', a, a, e);
        return isP(e + 1, ';') ? e + 1 : e;
      }
      return statement(j);
    }
    if (w === 'type' && T(i + 1)?.k === 'id' && (isP(i + 2, '=') || isP(i + 2, '<'))) return typeEnd(i);
    if (w === 'declare' && !isP(i + 1, '=') && !isP(i + 1, '(') && !isP(i + 1, '.')) return typeEnd(i);
    if (w === 'interface' && T(i + 1)?.k === 'id') return braceEnd(i);
    if (w === 'enum' && T(i + 1)?.k === 'id') return braceEnd(i);
    if (w === 'const' && isW(i + 1, 'enum')) return braceEnd(i);
    if (w === 'abstract' && isW(i + 1, 'class')) return braceEnd(i);
    if (w === 'class' && !isP(i + 1, '.')) return braceEnd(i);   // C17 refuses it
    if (w === 'function' || (w === 'async' && isW(i + 1, 'function'))) return functionEnd(i);
    if ((w === 'const' || w === 'let' || w === 'var') && (T(i + 1)?.k === 'id' || isP(i + 1, '{') || isP(i + 1, '[')) && !isP(i + 2, '.')) {
      if (isW(i + 1, 'enum')) return braceEnd(i);
      return declarationEnd(i);
    }
    if ((w === 'namespace' || w === 'module') && (T(i + 1)?.k === 'id' || T(i + 1)?.k === 'str') && !isP(i + 1, '.')) {
      flag(i, `module-scope ${w}: a namespace is an object that can hold state`);
      return braceEnd(i);
    }
    flag(i, STATEMENT);
    if (A.isOpen(i) && isP(i, '{')) return match[i]!;
    return Math.max(i, A.exprEnd(i, false));
  };
  for (let i = 0; i < n;) {
    if (A.parent[i] !== -1) { i++; continue; }
    i = Math.max(i, statement(i)) + 1;
  }

  // Writes into module-scope state: a module-scope binding re-assigned, and C10 / C11 with module-scope bindings shared.
  for (const w of A.writes) {
    const [s0, e] = strip(w.s, w.e);
    if (s0 !== e || T(s0)?.k !== 'id') continue;
    const b = A.resolve(toks[s0]!.v, s0);
    if (b !== undefined && b.kind !== 'import' && atModuleScope(b)) flag(w.at, `${w.op} of the module-scope binding ${toks[s0]!.v} (module scope keeps no state between calls)`);
  }
  const key = (x: Violation): string => `${x.line}|${x.rule}`;
  const before = new Set([...realmWrites(file, A), ...realmCalls(file, A)].map(key));
  for (const x of [...realmWrites(file, S), ...realmCalls(file, S)]) {
    if (!before.has(key(x))) v.push({ ...x, rule: `C14 write into module-scope state (${x.rule.replace(/^C1[01] /, '')})` });
  }

  // zod's registries, anywhere in the file (a registry, and the metadata zod keeps in one, outlive the call: C13 already
  // refuses globalRegistry and config): the name `registry` in any spelling, and `meta` called with an argument.
  const REG = 'zod registry: a registry holds what is put into it for the life of the process';
  for (let i = 0; i < n; i++) {
    const t = toks[i]!;
    if (t.k === 'id' && t.v === 'registry') flag(i, `${REG} (the name registry)`);
    else if (t.k === 'str' && isP(i - 1, '[') && match[i - 1] === i + 1 && (A.isExprEnd(i - 2) || isP(i - 2, '?.')) && literalValues(t.v).includes('registry')) flag(i, `${REG} (the member 'registry')`);
  }
  for (let i = 0; i < n; i++) {
    const t = toks[i]!;
    if (t.k === 'tplo' && isP(i - 1, '[') && match[i - 1] === i + 2 && T(i + 1)?.k === 'tplc' && (A.isExprEnd(i - 2) || isP(i - 2, '?.'))
      && literalValues(A.s.noComments.slice(t.at + 1, toks[i + 1]!.at)).includes('registry')) flag(i, `${REG} (the member \`registry\`)`);
  }
  for (const b of A.bindings) if (b.kind === 'import' && b.imported === 'registry') flag(b.at, `${REG} (registry imported by name)`);
  // The zod namespace is used only as the base of a member access (`z.string()`, `z['string']`), never as a value that
  // can be enumerated, passed on or stored (`Object.values(z)`, `configure(z)`, `const zz = z`), and its core, locales and
  // util namespaces (which hold the registry and the configuration) are not reached.
  for (let i = 0; i < n; i++) {
    const t = toks[i]!;
    if (t.k !== 'id' || isP(i - 1, '.') || isP(i - 1, '?.')) continue;
    const b = A.resolve(t.v, i);
    if (b === undefined || b.at === i || !isZod(b) || !['z', 'default', '*'].includes(b.imported ?? '')) continue;
    if (isW(i - 1, 'typeof') || isW(i - 1, 'as')) continue;   // a type position, or the local name in `import { z as zod }`
    const nx = toks[i + 1];
    if (nx === undefined || nx.k !== 'p' || !['.', '?.', '['].includes(nx.v)) { flag(i, `the zod namespace ${t.v} used as a value (use it only as z.member: a value can be enumerated, passed on or stored)`); continue; }
    const member = isP(i + 1, '[') ? (T(i + 2)?.k === 'str' && match[i + 1] === i + 3 ? literalValues(toks[i + 2]!.v)[0] : undefined) : T(i + 2)?.v;
    if (member !== undefined && ['core', 'locales', 'util'].includes(member)) flag(i, `the zod namespace ${member} reaches zod's registry and global configuration`);
  }
  for (const open of [...A.destructuredFrom.map((p) => p.open), ...A.assignPatterns.map((p) => p.open), ...A.paramPatterns]) {
    if (A.patternKeys(open).includes('registry')) flag(open, `${REG} (registry taken by destructuring)`);
  }
  for (let i = 0; i < n; i++) {
    if (!isP(i, '(') || match[i]! <= i || A.fnAt.has(i)) continue;
    const c = callAt(i);
    if (c === null || c === 'unknown') continue;
    const last = c.steps[c.steps.length - 1];
    const bare = last === undefined && c.root.kind === 'id' ? A.resolve(c.root.name, c.root.at) : undefined;
    const isMeta = (last !== undefined && last.kind !== 'call' && last.names.includes('meta'))
      || (bare !== undefined && (bare.kind === 'import' ? bare.imported === 'meta' : bare.key === 'meta'));
    if (isMeta && A.splitTop(i + 1, match[i]! - 1).some(([x, y]) => x <= y)) flag(i, 'zod metadata write: .meta(data) keeps the object in a zod registry for the life of the process (a description is .describe(string))');
  }
  return v;
}

/**
 * C15 NOTHING SCHEDULED BEYOND THE CALL. Intent: a connector's work ends when its method's promise settles: nothing it
 * starts runs later, and it holds no weak or finalization reference. Flags the names on SCHEDULING_NAMES anywhere in code
 * (a call, a value, a member, a key, a type; escaped spellings decode to the name) and as a quoted bracket key
 * (`o['setTimeout']`): the timers (setTimeout, setInterval, setImmediate and their clear functions), queueMicrotask,
 * WeakRef, FinalizationRegistry, MessageChannel / MessagePort (a message is delivered in a later task), addEventListener
 * / removeEventListener (a listener runs when its event fires: an AbortSignal's 'abort', the global
 * 'unhandledrejection'), AbortSignal (`AbortSignal.timeout` arms a timer), Atomics (`waitAsync`) and waitUntil (how a
 * Workers context outlives its response). `scheduler` is C2's. WeakMap and WeakSet are NOT on the list: inside a method
 * they are per-call containers like Map, and at module scope C14 already refuses them (a `new` expression).
 * CANNOT SEE: a promise the method starts and neither awaits nor returns (`void h.http(…).then(use)`): whether a promise
 * outlives the method is not decidable from tokens without flagging honest code; the handles refusing use after the call
 * ends are what stands behind it.
 */
function realmScheduling(file: string, A: Realm): Violation[] {
  const v: Violation[] = [];
  const line = (i: number): number => lineOf(A.s.code, A.toks[i]!.at);
  const what = '(nothing a connector starts may run after its method returns)';
  for (let i = 0; i < A.n; i++) {
    const t = A.toks[i]!;
    if (t.k === 'id' && SCHEDULING_NAMES.includes(t.v)) v.push({ file, line: line(i), rule: `C15 ${t.v} ${what}` });
  }
  for (const m of A.s.noComments.matchAll(QUOTED_KEY(SCHEDULING_NAMES))) v.push({ file, line: lineOf(A.s.noComments, m.index ?? 0), rule: `C15 ${m[2]} (quoted key) ${what}` });
  return v;
}

/**
 * C16 NO ACCESSOR BY ANY ROUTE. Intent: a connector creates no accessor property, by syntax or through any API that takes
 * a property descriptor. Flags `create` read off any object (`.create`, `?.create`, `['create']`) unless it is called at
 * once with exactly one argument and no spread: `Object.create(proto)` stays allowed, while `Object.create(p, descriptors)`,
 * `Object.create(...args)`, `Object.create.call(…)`, `const c = Object.create` and `[Object.create]` are refused (the
 * receiver is not resolved, so an alias of Object or a default parameter cannot hide it); and `create` taken by
 * destructuring (a declaration, an assignment, a parameter). The other routes are refused by earlier rules (pinned in
 * connector-rules.test.ts): `get` / `set` / `accessor` syntax (C11), Object.defineProperty / defineProperties and
 * `__defineGetter__` / `__defineSetter__` (C4), Reflect and Proxy (C2), Error.captureStackTrace, which installs a `stack`
 * accessor (C13), and classes (C17). CANNOT SEE: a descriptor-taking function of another module (the kit and the
 * protocol modules export none).
 */
function realmAccessorRoutes(file: string, A: Realm): Violation[] {
  const v: Violation[] = [];
  const { isP } = A;
  const line = (i: number): number => lineOf(A.s.code, A.toks[i]!.at);
  for (let i = 0; i < A.n; i++) {
    const t = A.toks[i]!;
    let after = -1;
    if (t.k === 'id' && t.v === 'create' && (isP(i - 1, '.') || isP(i - 1, '?.'))) after = i + 1;
    else if (t.k === 'str' && isP(i - 1, '[') && A.match[i - 1] === i + 1 && (A.isExprEnd(i - 2) || isP(i - 2, '?.')) && literalValues(t.v).includes('create')) after = i + 2;
    if (after < 0) continue;
    const open = isP(after, '(') ? after : isP(after, '?.') && isP(after + 1, '(') ? after + 1 : -1;
    if (open < 0) { v.push({ file, line: line(i), rule: 'C16 create read without a direct one-argument call (Object.create\'s second argument is a property-descriptor map, which can define accessors)' }); continue; }
    const args = A.splitTop(open + 1, A.match[open]! - 1).filter(([a, b]) => a <= b);
    if (args.length !== 1 || isP(args[0]![0], '...')) v.push({ file, line: line(i), rule: 'C16 create called with a property-descriptor map or a spread argument (it can define accessors)' });
  }
  for (const open of [...A.destructuredFrom.map((p) => p.open), ...A.assignPatterns.map((p) => p.open), ...A.paramPatterns]) {
    if (A.patternKeys(open).includes('create')) v.push({ file, line: line(open), rule: 'C16 create taken by destructuring (Object.create must be called directly, with one argument)' });
  }
  return v;
}

/**
 * C17 NO CLASS, NO SUPER. Intent: a connector is plain functions and object literals. `super` reaches a shared object
 * (`super.push` in a class extending Array IS Array.prototype.push; in an object literal's method it is Object.prototype),
 * and C10 / C11 read `super` as the class's own fresh object; a class body also keeps static state across calls and is
 * the one place C10 trusts `this`. Flags the keywords `class` and `super` anywhere in code (declarations, expressions,
 * `super(…)`, `super.x`, `super['x']`), not a member or a key named so (`o.class`, `{ class: 'read' }`).
 */
function realmClasses(file: string, A: Realm): Violation[] {
  const v: Violation[] = [];
  const { isP } = A;
  const line = (i: number): number => lineOf(A.s.code, A.toks[i]!.at);
  for (let i = 0; i < A.n; i++) {
    const t = A.toks[i]!;
    if (t.k !== 'id' || (t.v !== 'class' && t.v !== 'super') || isP(i - 1, '.') || isP(i - 1, '?.')) continue;
    if (isP(i + 1, ':') || (isP(i + 1, '?') && isP(i + 2, ':'))) continue;   // a key or a type member named so
    v.push({ file, line: line(i), rule: t.v === 'class' ? 'C17 class (connectors are functions and object literals: a class keeps static state and reaches shared prototypes)' : 'C17 super (it reaches a shared prototype object: super.push is Array.prototype.push)' });
  }
  return v;
}

/** C14–C17 for one file (files outside src/connectors/ are not subject to them); part of connectorRulesAll. */
export function connectorStateRules(file: string, src: string): Violation[] {
  if (!file.startsWith(CONNECTOR_DIR)) return [];
  const A = analyzeRealm(src);
  return dedupe([...realmModuleState(file, A, analyzeRealm(src, true)), ...realmScheduling(file, A), ...realmAccessorRoutes(file, A), ...realmClasses(file, A)]);
}

// ---------------------------------------------------------------------------------------------
// Added in S2 (writer W8, for the import-name rules of source-scan.test.ts). Additive: nothing above changed.
//  - importClausesOf: for every `import … from '<spec>'` and `export … from '<spec>'` of a lexed file, WHICH names it
//    brings in. A rule such as "src/mcp/handler.ts may import `loadSettings` and nothing else from src/settings/store.ts"
//    needs the clause; moduleRefsOf reports only the specifier.

export interface ImportedName {
  /** The name as the exporting module spells it: `a` for `a as b`, `default` for a default import, `*` for a namespace. */
  name: string;
  /** `import { type A }` marks the name; a clause of `import type …` marks every name. */
  typeOnly: boolean;
}
export interface ImportClause {
  /** The module specifier; null when the quote cannot be read as one plain string. */
  spec: string | null;
  line: number;
  form: 'import' | 'export-from';
  /** True for `import type …` / `export type … from` (the whole statement is erased). */
  typeOnly: boolean;
  names: ImportedName[];
}

/**
 * The named, default and namespace imports of every `… from '<spec>'` statement, in source order. The clause is read from
 * the lexed `code` (string contents blanked, so a quoted export name `{ 'a-b' as c }` is seen as a blank name, never as
 * another identifier); a side-effect import (`import '<spec>'`) and a dynamic `import()` have no clause and are not listed:
 * use moduleRefsOf for those.
 */
export function importClausesOf(s: Stripped): ImportClause[] {
  const { noComments, code } = s;
  const keywords = [...code.matchAll(/(?<![\w$.])(import|export)(?![\w$])/g)].map((m) => ({ at: m.index ?? 0, end: (m.index ?? 0) + m[0].length, word: m[1]! }));
  const out: ImportClause[] = [];
  for (const m of code.matchAll(/(?<![\w$.])from\s*(['"])/g)) {
    const at = m.index ?? 0;
    let kw: (typeof keywords)[number] | undefined;
    for (const k of keywords) { if (k.at < at) kw = k; else break; }
    if (kw === undefined) continue;
    let clause = code.slice(kw.end, at).trim();
    const quote = at + m[0].length - 1;
    const close = noComments.indexOf(noComments[quote]!, quote + 1);
    const spec = close < 0 || noComments.slice(quote + 1, close).includes('\n') ? null : noComments.slice(quote + 1, close);
    const stmtType = /^type(?![\w$])\s*(?:[{*]|[A-Za-z_$])/.test(clause) && !/^type\s*,/.test(clause);
    if (stmtType) clause = clause.replace(/^type\s*/, '');
    const names: ImportedName[] = [];
    const braces = /\{([^{}]*)\}/.exec(clause);
    const outside = braces === null ? clause : clause.replace(braces[0], ',');
    for (const part of outside.split(',')) {
      const p = part.trim();
      if (p === '') continue;
      const ns = /^\*\s*(?:as\s+[\w$]+)?$/.exec(p);
      names.push({ name: ns !== null ? '*' : 'default', typeOnly: stmtType });
    }
    if (braces !== null) {
      for (const part of braces[1]!.split(',')) {
        const p = part.trim();
        if (p === '') continue;
        const typed = /^type\s+(?=[\w$'"])/.test(p) && !/^type\s+as\s*$/.test(p);
        const bare = (typed ? p.replace(/^type\s+/, '') : p).split(/\s+as\s+/)[0]!.trim();
        names.push({ name: bare, typeOnly: stmtType || typed });
      }
    }
    out.push({ spec, line: lineOf(noComments, at), form: kw.word === 'export' ? 'export-from' : 'import', typeOnly: stmtType, names });
  }
  return out.sort((a, b) => a.line - b.line);
}
