// The pattern dialect and the host checker of the route-spec checker (GATEWAY-P4c plan §5(e), §7 W2; GATEWAY-CONTRACTS
// C§3; SEC-76, SEC-77, SEC-98). Pure: no I/O, no environment, no storage, no logging, nothing evaluated at module load
// beyond constant tables. No value taken from a declaration, a setting or a request ever appears in a result or a
// thrown message: every outcome is a closed code.
//
// PATTERNS. Manifest path patterns and host label patterns are written in a small subset of JavaScript regular-expression
// syntax (the dialect, below) and are NEVER handed to the RegExp engine: they are compiled to a program for a Pike VM
// (Thompson NFA simulation with capture slots) that this module runs itself. The VM visits each state (an instruction,
// with its count for a counted repetition of one class such as `[a-z]{0,2047}`) at most once per input position, so a
// match costs O(input length × pattern weight) steps whatever the pattern and the input; the weight is capped
// (MAX_WEIGHT, and MAX_PROGRAM instructions), so a match is linear in the input length. The VM reproduces the
// leftmost-first (backtracking) semantics of `new RegExp('^(?:' + src + ')$')` for every pattern the dialect accepts
// (the dialect refuses the constructs where a Pike VM and a backtracking engine could disagree: captures under a
// repetition or an alternative, and repetitions of something that can match the empty string). Anchoring is added by
// the compiler: `^` and `$` cannot be written.
//
// HOSTS. A host is one of: a fixed name; a label pattern under a literal suffix of at least two labels; a name held by
// a setting; the exact extra names of an extras setting. Every host, declared or matched, is a lowercase ASCII DNS name
// of at least two labels with no trailing dot, port, userinfo, brackets or IP literal in any spelling, and passes the
// owner-host rule (`checkOwnerHost`, SEC-77). A label pattern matches exactly ONE label, never a dot, never the bare
// suffix, and never a reserved-hyphen (`xn--`) label.
//
// CAPTURED BUILT-INS (D4c-mail-1 "realm", plan §2.9 item 3): as in routes.ts, every decision that relies on a built-in a
// connector could reach by name, or that the intrinsics record holds, uses the function src/core/intrinsics.ts captured
// at load: freezing, array and own-key tests, the pattern registry (WeakMap) and the VM's and intersection's own Sets and
// Maps, regular-expression execution, number parsing, Math.floor / Math.min, String.fromCharCode. The VM's arrays are
// array literals (never the `Array` or `Int32Array` globals). Left live, deliberately: String and Array prototype methods
// on this module's own values (slice, split, includes, every, map, filter, sort, push, pop, iterators), which are not in
// the record and which a connector cannot name (rule C4); the dialect tables built at module load; and checkOwnerHost /
// checkOwnerUrl (src/config/load.ts, outside this module). Matching, the dialect and binding are unchanged.
import { checkOwnerHost, checkOwnerUrl } from '../config/load';
import {
  floor, freeze, fromCharCode, hasOwnProperty, isArray, keys as objectKeys, mapGet, mapSet, min, newMap, newSet, newWeakMap, nullObject,
  parseIntRadix, regExpExec, regExpTest, setAdd, setHas, weakMapGet, weakMapSet,
} from '../core/intrinsics';
import type { HostDecl } from './contract';

// =====================================================================================================================
// The dialect

/** Which dialect a pattern is written in: a route path (matched against the percent-encoded pathname) or one host label. */
export type PatternDialect = 'path' | 'label';

/** Closed compile codes of the pattern dialect. */
export const PATTERN_PROBLEM_CODES = [
  'pattern_not_string', 'pattern_too_long', 'pattern_empty', 'path_not_rooted', 'syntax', 'char_not_allowed',
  'wildcard_dot', 'label_dot', 'anchor', 'alternation_top_level', 'alternative_empty', 'group_unnamed', 'group_syntax',
  'group_empty', 'lookaround', 'escape_unsupported', 'class_empty', 'class_negated', 'class_range',
  'class_crosses_segment', 'quantifier_nothing', 'quantifier_bounds', 'quantifier_lazy', 'quantifier_stacked',
  'quantified_empty', 'capture_name_invalid', 'capture_duplicate', 'capture_not_mandatory', 'capture_nested',
  'capture_may_be_empty', 'capture_too_many', 'capture_in_label', 'label_may_be_empty', 'pattern_too_large',
] as const;
export type PatternProblemCode = (typeof PATTERN_PROBLEM_CODES)[number];

/** Longest pattern source accepted, per dialect. */
export const MAX_PATTERN_SOURCE: Readonly<Record<PatternDialect, number>> = freeze({ path: 512, label: 128 });
/** Most VM instructions a compiled pattern may have. */
export const MAX_PROGRAM = 1024;
/**
 * Most VM states a compiled pattern may have: one per instruction, plus, for a counted repetition of one class, one per
 * count it must track (its upper bound, or its lower bound when it has none). Bounds the per-character cost of a match.
 */
export const MAX_WEIGHT = 8192;
/** Largest bound a quantifier on ONE character class may name (a counted VM state, never expanded). */
export const MAX_COUNT = 2048;
/** Largest bound a quantifier on a group may name (the group is expanded that many times). */
export const MAX_QUANTIFIER = 64;
/** Most named captures in one path pattern. */
export const MAX_CAPTURES = 8;

/**
 * The characters a canonical percent-encoded path may contain (RFC 3986 pchar plus '/'): unreserved, sub-delims, ':',
 * '@', '%' (escapes only) and '/'. The route checker refuses any other character before a pattern is run.
 */
export const PATH_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~%!$&'()*+,;=:@/";
/** The characters of a host label. */
export const LABEL_ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789-';

const REGEX_SPECIAL = '.$()*+?[]{}|^\\';
/** Path dialect: characters written unescaped as literals (the path alphabet minus regex syntax). */
const PATH_LITERALS = new Set([...PATH_ALPHABET].filter((c) => !REGEX_SPECIAL.includes(c)));
/** Path dialect: `\x` escapes that denote the literal x (every one a path character). */
const PATH_ESCAPES = new Set(['.', '$', '(', ')', '*', '+', '-', '/']);
/** Path dialect: characters written unescaped inside a class. */
const PATH_CLASS_LITERALS = new Set([...PATH_ALPHABET]);
const LABEL_LITERALS = new Set([...LABEL_ALPHABET]);

const CAPTURE_NAME_RE = /^[A-Za-z][A-Za-z0-9_]{0,31}$/;

type CharSet = readonly boolean[];
type Node =
  | { readonly t: 'set'; readonly set: CharSet }
  | { readonly t: 'seq'; readonly items: readonly Node[] }
  | { readonly t: 'alt'; readonly alts: readonly Node[] }
  | { readonly t: 'group'; readonly name: string | null; readonly body: Node }
  | { readonly t: 'rep'; readonly body: Node; readonly min: number; readonly max: number };

class PatternError {
  constructor(readonly code: PatternProblemCode) {}
}

function emptySet(): boolean[] {
  const s: boolean[] = [];
  for (let i = 0; i < 128; i++) s[i] = false;
  return s;
}
function singleton(c: string): CharSet {
  const s = emptySet();
  s[c.charCodeAt(0)] = true;
  return s;
}
function digits(): boolean[] {
  const s = emptySet();
  for (let c = 48; c <= 57; c++) s[c] = true;
  return s;
}
function charKind(c: string): 'digit' | 'lower' | 'upper' | null {
  if (c >= '0' && c <= '9') return 'digit';
  if (c >= 'a' && c <= 'z') return 'lower';
  if (c >= 'A' && c <= 'Z') return 'upper';
  return null;
}

class Parser {
  private pos = 0;
  constructor(private readonly src: string, private readonly dialect: PatternDialect) {}

  parse(): Node {
    const node = this.alt(0);
    if (this.pos < this.src.length) throw new PatternError('syntax');
    return node;
  }

  private peek(): string | undefined {
    return this.src[this.pos];
  }

  private alt(depth: number): Node {
    const alts: Node[] = [this.seq()];
    while (this.peek() === '|') {
      if (depth === 0) throw new PatternError('alternation_top_level');
      this.pos++;
      alts.push(this.seq());
    }
    if (alts.length === 1) return alts[0]!;
    if (alts.some((a) => a.t === 'seq' && a.items.length === 0)) throw new PatternError('alternative_empty');
    return { t: 'alt', alts };
  }

  private seq(): Node {
    const items: Node[] = [];
    for (let c = this.peek(); c !== undefined && c !== '|' && c !== ')'; c = this.peek()) {
      const atom = this.atom();
      items.push(this.quantified(atom));
    }
    return items.length === 1 ? items[0]! : { t: 'seq', items };
  }

  private atom(): Node {
    const c = this.peek()!;
    if (c === '(') return this.group();
    if (c === '[') return this.charClass();
    if (c === '.') throw new PatternError(this.dialect === 'label' ? 'label_dot' : 'wildcard_dot');
    if (c === '^' || c === '$') throw new PatternError('anchor');
    if (c === '*' || c === '+' || c === '?') throw new PatternError('quantifier_nothing');
    if (c === '{' || c === '}' || c === ']') throw new PatternError('syntax');
    if (c === '\\') return this.escape();
    this.pos++;
    if (this.dialect === 'label' ? !setHas(LABEL_LITERALS, c) : !setHas(PATH_LITERALS, c)) throw new PatternError('char_not_allowed');
    return { t: 'set', set: singleton(c) };
  }

  /** `\d`, or an identity escape of a character the dialect allows. Inside a class, the same set. */
  private escape(): Node & { t: 'set' } {
    const e = this.src[this.pos + 1];
    this.pos += 2;
    if (e === undefined) throw new PatternError('syntax');
    if (e === 'd') return { t: 'set', set: digits() };
    if (this.dialect === 'label') {
      if (e === '.') throw new PatternError('label_dot');
      if (e === '-') return { t: 'set', set: singleton('-') };
      throw new PatternError('escape_unsupported');
    }
    if (setHas(PATH_ESCAPES, e)) return { t: 'set', set: singleton(e) };
    throw new PatternError('escape_unsupported');
  }

  private group(): Node {
    const rest = this.src.slice(this.pos);
    let name: string | null = null;
    if (rest.startsWith('(?:')) {
      this.pos += 3;
    } else if (rest.startsWith('(?=') || rest.startsWith('(?!') || rest.startsWith('(?<=') || rest.startsWith('(?<!')) {
      throw new PatternError('lookaround');
    } else if (rest.startsWith('(?<')) {
      const close = rest.indexOf('>');
      if (close < 0) throw new PatternError('group_syntax');
      name = rest.slice(3, close);
      if (!regExpTest(CAPTURE_NAME_RE, name)) throw new PatternError('capture_name_invalid');
      this.pos += close + 1;
    } else if (rest.startsWith('(?')) {
      throw new PatternError('group_syntax');
    } else {
      throw new PatternError('group_unnamed');
    }
    if (this.peek() === ')') throw new PatternError('group_empty');
    const body = this.alt(1);
    if (this.peek() !== ')') throw new PatternError('syntax');
    this.pos++;
    return { t: 'group', name, body };
  }

  private charClass(): Node {
    this.pos++;
    let negated = false;
    if (this.peek() === '^') {
      if (this.dialect === 'label') throw new PatternError('class_negated');
      negated = true;
      this.pos++;
    }
    if (this.peek() === ']') throw new PatternError('class_empty');
    const set = emptySet();
    const literalOk = (c: string): boolean => (this.dialect === 'label' ? setHas(LABEL_LITERALS, c) : setHas(PATH_CLASS_LITERALS, c));
    for (;;) {
      const c = this.peek();
      if (c === undefined) throw new PatternError('syntax');
      if (c === ']') {
        this.pos++;
        break;
      }
      if (c === '[') throw new PatternError('syntax');
      let lo: string | null;
      if (c === '\\') {
        const node = this.escape();
        const members = node.set.flatMap((b, i) => (b ? [i] : []));
        if (members.length !== 1) {
          for (const m of members) set[m] = true;
          if (this.peek() === '-' && this.src[this.pos + 1] !== ']') throw new PatternError('class_range');
          continue;
        }
        lo = fromCharCode(members[0]!);
      } else {
        if (!literalOk(c)) throw new PatternError('char_not_allowed');
        lo = c;
        this.pos++;
      }
      if (this.peek() === '-' && this.src[this.pos + 1] !== undefined && this.src[this.pos + 1] !== ']') {
        const hi = this.src[this.pos + 1]!;
        const lk = charKind(lo);
        if (hi === '\\' || lk === null || charKind(hi) !== lk || hi < lo) throw new PatternError('class_range');
        for (let k = lo.charCodeAt(0); k <= hi.charCodeAt(0); k++) set[k] = true;
        this.pos += 2;
        continue;
      }
      set[lo.charCodeAt(0)] = true;
    }
    const final = negated ? set.map((b) => !b) : set;
    if (this.dialect === 'path' && final['/'.charCodeAt(0)] === true) throw new PatternError('class_crosses_segment');
    return { t: 'set', set: final };
  }

  private quantified(atom: Node): Node {
    const c = this.peek();
    let min: number;
    let max: number;
    if (c === '?') { min = 0; max = 1; this.pos++; }
    else if (c === '*') { min = 0; max = Infinity; this.pos++; }
    else if (c === '+') { min = 1; max = Infinity; this.pos++; }
    else if (c === '{') {
      const m = regExpExec(/^\{(\d{1,5})(?:(,)(\d{1,5})?)?\}/, this.src.slice(this.pos));
      if (m === null) throw new PatternError('syntax');
      // One to five ASCII digits each: parseInt in base 10 gives exactly what Number() gave.
      min = parseIntRadix(m[1]!, 10);
      max = m[2] === undefined ? min : m[3] === undefined ? Infinity : parseIntRadix(m[3], 10);
      const limit = atom.t === 'set' ? MAX_COUNT : MAX_QUANTIFIER;
      if (min > limit || (max !== Infinity && (max > limit || max < min)) || max === 0) throw new PatternError('quantifier_bounds');
      this.pos += m[0].length;
    } else {
      return atom;
    }
    const next = this.peek();
    if (next === '?') throw new PatternError('quantifier_lazy');
    if (next === '*' || next === '+' || next === '{') throw new PatternError('quantifier_stacked');
    if (canMatchEmpty(atom)) throw new PatternError('quantified_empty');
    if (hasCapture(atom)) throw new PatternError('capture_not_mandatory');
    return { t: 'rep', body: atom, min, max };
  }
}

function canMatchEmpty(n: Node): boolean {
  switch (n.t) {
    case 'set': return false;
    case 'seq': return n.items.every(canMatchEmpty);
    case 'alt': return n.alts.some(canMatchEmpty);
    case 'group': return canMatchEmpty(n.body);
    case 'rep': return n.min === 0 || canMatchEmpty(n.body);
  }
}
function hasCapture(n: Node): boolean {
  switch (n.t) {
    case 'set': return false;
    case 'seq': return n.items.some(hasCapture);
    case 'alt': return n.alts.some(hasCapture);
    case 'group': return n.name !== null || hasCapture(n.body);
    case 'rep': return hasCapture(n.body);
  }
}

/** Collects the named captures in order, refusing optional (under an alternative), nested or possibly-empty ones. */
function captureNames(n: Node, dialect: PatternDialect): string[] {
  const names: string[] = [];
  const walk = (x: Node, underAlt: boolean, underCapture: boolean): void => {
    switch (x.t) {
      case 'set': return;
      case 'seq': for (const i of x.items) walk(i, underAlt, underCapture); return;
      case 'alt': for (const a of x.alts) walk(a, true, underCapture); return;
      case 'rep': walk(x.body, underAlt, underCapture); return;
      case 'group':
        if (x.name !== null) {
          if (dialect === 'label') throw new PatternError('capture_in_label');
          if (underAlt) throw new PatternError('capture_not_mandatory');
          if (underCapture) throw new PatternError('capture_nested');
          if (canMatchEmpty(x.body)) throw new PatternError('capture_may_be_empty');
          if (names.includes(x.name)) throw new PatternError('capture_duplicate');
          names.push(x.name);
        }
        walk(x.body, underAlt, underCapture || x.name !== null);
    }
  };
  walk(n, false, false);
  if (names.length > MAX_CAPTURES) throw new PatternError('capture_too_many');
  return names;
}

// ---------------------------------------------------------------------------------------------------------------------
// The VM program

const OP_CHAR = 0;
const OP_SPLIT = 1;
const OP_JMP = 2;
const OP_SAVE = 3;
const OP_MATCH = 4;
/** A counted repetition of one class: the thread carries a count (exact up to `max`; saturating at `min` when unbounded). */
const OP_REP = 5;
interface Inst {
  op: number;
  /** OP_CHAR / OP_REP: the accepted ASCII codes. */
  set: CharSet | null;
  /** OP_SPLIT/OP_JMP: preferred target; OP_SAVE: the slot. */
  x: number;
  /** OP_SPLIT: the other target. */
  y: number;
  /** OP_REP bounds (max may be Infinity). */
  min: number;
  max: number;
}
/** The distinct counts an OP_REP state must track. */
const repStates = (i: Inst): number => (i.max === Infinity ? i.min : i.max) + 1;
/** A state's key: instruction and count. */
const COUNT_SPAN = MAX_COUNT + 2;

class Emitter {
  readonly prog: Inst[] = [];
  weight = 0;
  constructor(private readonly names: readonly string[]) {}

  private push(i: Omit<Inst, 'min' | 'max'> & Partial<Pick<Inst, 'min' | 'max'>>): number {
    const inst: Inst = { min: 0, max: 0, ...i };
    this.weight += inst.op === OP_REP ? repStates(inst) : 1;
    if (this.prog.length >= MAX_PROGRAM || this.weight > MAX_WEIGHT) throw new PatternError('pattern_too_large');
    this.prog.push(inst);
    return this.prog.length - 1;
  }

  emit(n: Node): void {
    switch (n.t) {
      case 'set':
        this.push({ op: OP_CHAR, set: n.set, x: 0, y: 0 });
        return;
      case 'seq':
        for (const i of n.items) this.emit(i);
        return;
      case 'group': {
        const k = n.name === null ? -1 : this.names.indexOf(n.name);
        if (k >= 0) this.push({ op: OP_SAVE, set: null, x: 2 * k, y: 0 });
        this.emit(n.body);
        if (k >= 0) this.push({ op: OP_SAVE, set: null, x: 2 * k + 1, y: 0 });
        return;
      }
      case 'alt': {
        const jumps: Inst[] = [];
        n.alts.forEach((a, idx) => {
          if (idx < n.alts.length - 1) {
            const split = this.push({ op: OP_SPLIT, set: null, x: 0, y: 0 });
            this.prog[split]!.x = split + 1;
            this.emit(a);
            const j = this.push({ op: OP_JMP, set: null, x: 0, y: 0 });
            jumps.push(this.prog[j]!);
            this.prog[split]!.y = this.prog.length;
          } else {
            this.emit(a);
          }
        });
        for (const j of jumps) j.x = this.prog.length;
        return;
      }
      case 'rep': {
        if (n.body.t === 'set') {
          // One class: a counted state, never expanded (`[a-z]{0,2047}` costs 2048 states, not 4096 instructions).
          this.push({ op: OP_REP, set: n.body.set, x: 0, y: 0, min: n.min, max: n.max });
          return;
        }
        for (let i = 0; i < n.min; i++) this.emit(n.body);
        if (n.max === Infinity) {
          const split = this.push({ op: OP_SPLIT, set: null, x: 0, y: 0 });
          this.prog[split]!.x = split + 1;
          this.emit(n.body);
          this.push({ op: OP_JMP, set: null, x: split, y: 0 });
          this.prog[split]!.y = this.prog.length;
        } else {
          const splits: number[] = [];
          for (let i = n.min; i < n.max; i++) {
            const split = this.push({ op: OP_SPLIT, set: null, x: 0, y: 0 });
            this.prog[split]!.x = split + 1;
            splits.push(split);
            this.emit(n.body);
          }
          for (const s of splits) this.prog[s]!.y = this.prog.length;
        }
      }
    }
  }
}

/** A compiled pattern: an opaque, frozen handle (the program is held privately). */
export interface CompiledPattern {
  readonly dialect: PatternDialect;
  /** The named captures, in source order. */
  readonly captures: readonly string[];
  /** VM states: instructions plus the counts of counted repetitions (≤ MAX_WEIGHT). A match costs at most
   *  (input length + 1) × 4 × weight steps. */
  readonly weight: number;
}
interface PatternInternals { readonly prog: readonly Inst[]; readonly names: readonly string[] }
const PATTERNS = newWeakMap<CompiledPattern, PatternInternals>();

export type PatternCompileResult =
  | { readonly ok: true; readonly pattern: CompiledPattern }
  | { readonly ok: false; readonly code: PatternProblemCode };

/** Compiles a pattern source of the dialect, anchored at both ends. Never throws; a refusal is one closed code. */
export function compilePattern(src: unknown, dialect: PatternDialect): PatternCompileResult {
  try {
    if (typeof src !== 'string') return fail('pattern_not_string');
    if (src.length === 0) return fail('pattern_empty');
    if (src.length > MAX_PATTERN_SOURCE[dialect]) return fail('pattern_too_long');
    if (dialect === 'path' && !src.startsWith('/')) return fail('path_not_rooted');
    const ast = new Parser(src, dialect).parse();
    // Rooted: the first atom is the literal '/' itself, never quantified ('/*a' or '/?a' would make it optional).
    const first = ast.t === 'seq' ? ast.items[0] : ast;
    const slash = '/'.charCodeAt(0);
    if (dialect === 'path' && (first === undefined || first.t !== 'set' || first.set.filter((b) => b).length !== 1 || first.set[slash] !== true)) {
      return fail('path_not_rooted');
    }
    const names = captureNames(ast, dialect);
    if (dialect === 'label' && canMatchEmpty(ast)) return fail('label_may_be_empty');
    const em = new Emitter(names);
    em.emit(ast);
    em.prog.push({ op: OP_MATCH, set: null, x: 0, y: 0, min: 0, max: 0 });
    const prog = freeze(em.prog.map((i) => freeze({ ...i })));
    const pattern: CompiledPattern = freeze({ dialect, captures: freeze([...names]), weight: em.weight + 1 });
    weakMapSet(PATTERNS, pattern, freeze({ prog, names: pattern.captures }));
    return freeze({ ok: true, pattern });
  } catch (e) {
    return fail(e instanceof PatternError ? e.code : 'syntax');
  }
}
function fail(code: PatternProblemCode): PatternCompileResult {
  return freeze({ ok: false, code });
}

/** The outcome of one VM run: the raw (undecoded) captures on a match, else null; and the steps taken. */
export interface PatternRun {
  readonly captures: Readonly<Record<string, string>> | null;
  readonly steps: number;
}

/**
 * Runs a compiled pattern against the whole input (anchored at both ends). Linear: each VM state (instruction, and
 * count for a counted repetition) is visited at most once per input position, so a match costs at most (input length
 * + 1) × 4 × weight steps. An input with a character outside ASCII never matches a class or literal. Never throws.
 */
export function execPattern(p: CompiledPattern, input: string): PatternRun {
  const internals = weakMapGet(PATTERNS, p);
  if (internals === undefined || typeof input !== 'string') return { captures: null, steps: 0 };
  const { prog, names } = internals;
  const nslots = names.length * 2;
  // The generation mark per instruction (was an Int32Array: zero-filled, small integers, so a plain array is the same).
  const mark: number[] = [];
  for (let k = 0; k < prog.length; k++) mark[k] = 0;
  let repSeen = newSet<number>();
  let steps = 0;
  let gen = 0;
  type Thread = { pc: number; cnt: number; caps: readonly number[] };
  const add = (list: Thread[], pc0: number, cnt0: number, caps0: readonly number[], pos: number): void => {
    const stack: Thread[] = [{ pc: pc0, cnt: cnt0, caps: caps0 }];
    while (stack.length > 0) {
      const { pc, cnt, caps } = stack.pop()!;
      steps++;
      const inst = prog[pc]!;
      if (inst.op === OP_REP) {
        const key = pc * COUNT_SPAN + cnt;
        if (setHas(repSeen, key)) continue;
        setAdd(repSeen, key);
        // Greedy: consuming another character has priority over leaving (pushed last, so popped after this subtree).
        if (cnt < inst.max) list.push({ pc, cnt, caps });
        if (cnt >= inst.min) stack.push({ pc: pc + 1, cnt: 0, caps });
        continue;
      }
      if (mark[pc] === gen) continue;
      mark[pc] = gen;
      if (inst.op === OP_JMP) {
        stack.push({ pc: inst.x, cnt: 0, caps });
      } else if (inst.op === OP_SPLIT) {
        stack.push({ pc: inst.y, cnt: 0, caps });
        stack.push({ pc: inst.x, cnt: 0, caps });
      } else if (inst.op === OP_SAVE) {
        const c = caps.slice();
        c[inst.x] = pos;
        stack.push({ pc: pc + 1, cnt: 0, caps: c });
      } else {
        list.push({ pc, cnt: 0, caps });
      }
    }
  };
  gen = 1;
  let clist: Thread[] = [];
  const caps0: number[] = [];
  for (let k = 0; k < nslots; k++) caps0[k] = -1;
  add(clist, 0, 0, caps0, 0);
  for (let i = 0; i < input.length && clist.length > 0; i++) {
    const ch = input.charCodeAt(i);
    gen++;
    repSeen = newSet<number>();
    const nlist: Thread[] = [];
    for (const t of clist) {
      steps++;
      const inst = prog[t.pc]!;
      if (ch >= 128 || inst.set === null || inst.set[ch] !== true) continue;
      if (inst.op === OP_CHAR) add(nlist, t.pc + 1, 0, t.caps, i + 1);
      else if (inst.op === OP_REP) add(nlist, t.pc, inst.max === Infinity ? min(t.cnt + 1, inst.min) : t.cnt + 1, t.caps, i + 1);
    }
    clist = nlist;
    if (clist.length === 0) return { captures: null, steps };
  }
  for (const t of clist) {
    steps++;
    if (prog[t.pc]!.op === OP_MATCH) {
      const out: Record<string, string> = nullObject<Record<string, string>>();
      names.forEach((n, k) => {
        const a = t.caps[2 * k]!;
        const b = t.caps[2 * k + 1]!;
        out[n] = a >= 0 && b >= a ? input.slice(a, b) : '';
      });
      return { captures: freeze(out), steps };
    }
  }
  return { captures: null, steps };
}

/** True when the whole input matches. */
export function patternMatches(p: CompiledPattern, input: string): boolean {
  return execPattern(p, input).captures !== null;
}

/**
 * Whether two compiled patterns can match a common input over `alphabet` (product automaton over the two programs,
 * breadth first). Never false when they meet: exact for every construct except a counted repetition's upper bound,
 * which is ignored (so `[a-z]{1,3}` and `[a-z]{5}` are reported as meeting). Null when more than `budget` state pairs
 * would have to be visited (callers treat null as "they may overlap", failing closed).
 */
export function patternsIntersect(a: CompiledPattern, b: CompiledPattern, alphabet: string = PATH_ALPHABET, budget = 200_000): boolean | null {
  const ia = weakMapGet(PATTERNS, a);
  const ib = weakMapGet(PATTERNS, b);
  if (ia === undefined || ib === undefined) return null;
  // The distinct ASCII codes of the alphabet, in first-occurrence order.
  const codes: number[] = [];
  for (const c of alphabet) {
    const k = c.charCodeAt(0);
    if (k < 128 && !codes.includes(k)) codes.push(k);
  }
  // A state is (instruction, count) encoded as pc * COUNT_SPAN + count. Over-approximation: a counted repetition's upper
  // bound is ignored and its count saturates at its lower bound, so the result may be "true" where the bounds would
  // keep the languages apart (failing closed), never "false" where they meet.
  const closureOf = (prog: readonly Inst[]): ((state: number) => readonly number[]) => {
    const memo = newMap<number, readonly number[]>();
    return (start: number) => {
      const hit = mapGet(memo, start);
      if (hit !== undefined) return hit;
      const out: number[] = [];
      const seen = newSet<number>();
      const stack = [start];
      while (stack.length > 0) {
        const s = stack.pop()!;
        if (setHas(seen, s)) continue;
        setAdd(seen, s);
        const pc = floor(s / COUNT_SPAN);
        const inst = prog[pc]!;
        if (inst.op === OP_JMP) stack.push(inst.x * COUNT_SPAN);
        else if (inst.op === OP_SPLIT) stack.push(inst.y * COUNT_SPAN, inst.x * COUNT_SPAN);
        else if (inst.op === OP_SAVE) stack.push((pc + 1) * COUNT_SPAN);
        else if (inst.op === OP_REP) {
          out.push(s);
          if (s % COUNT_SPAN >= inst.min) stack.push((pc + 1) * COUNT_SPAN);
        } else out.push(s);
      }
      mapSet(memo, start, out);
      return out;
    };
  };
  const after = (prog: readonly Inst[], s: number): number => {
    const pc = floor(s / COUNT_SPAN);
    const inst = prog[pc]!;
    return inst.op === OP_REP ? pc * COUNT_SPAN + min(s % COUNT_SPAN + 1, inst.min) : (pc + 1) * COUNT_SPAN;
  };
  const ca = closureOf(ia.prog);
  const cb = closureOf(ib.prog);
  const seen = newSet<number>();
  const width = ib.prog.length * COUNT_SPAN;
  const queue: number[] = [];
  let head = 0;
  const enqueue = (sa: number, sb: number): void => {
    const key = sa * width + sb;
    if (!setHas(seen, key)) {
      setAdd(seen, key);
      queue.push(key);
    }
  };
  for (const sa of ca(0)) for (const sb of cb(0)) enqueue(sa, sb);
  while (head < queue.length) {
    // Every key seen is queued exactly once, so queue.length is the size of `seen` (no live Set size getter).
    if (queue.length > budget) return null;
    const key = queue[head++]!;
    const sa = floor(key / width);
    const sb = key % width;
    const xa = ia.prog[floor(sa / COUNT_SPAN)]!;
    const xb = ib.prog[floor(sb / COUNT_SPAN)]!;
    if (xa.op === OP_MATCH && xb.op === OP_MATCH) return true;
    if (xa.set === null || xb.set === null) continue;
    let common = false;
    for (const c of codes) {
      if (xa.set[c] === true && xb.set[c] === true) {
        common = true;
        break;
      }
    }
    if (!common) continue;
    for (const na of ca(after(ia.prog, sa))) for (const nb of cb(after(ib.prog, sb))) enqueue(na, nb);
  }
  return false;
}

// =====================================================================================================================
// Hosts

/** Closed codes of host declarations, host settings and host matching. */
export const HOST_PROBLEM_CODES = [
  'host_decl_invalid', 'host_fixed_invalid', 'host_fixed_forbidden', 'host_suffix_invalid', 'host_suffix_forbidden',
  'host_suffix_too_short', 'host_label_pattern_invalid', 'host_setting_name_invalid', 'host_setting_missing',
  'host_setting_invalid', 'host_setting_forbidden', 'host_extras_invalid', 'host_extras_too_many',
] as const;
export type HostProblemCode = (typeof HOST_PROBLEM_CODES)[number];

/** Why a hostname was refused (closed). */
export const HOST_REFUSAL_RULES = ['host_malformed', 'host_forbidden', 'host_not_declared'] as const;
export type HostRefusalRule = (typeof HOST_REFUSAL_RULES)[number];

/** A settings key that may name a host or a host list. */
export const SETTING_NAME_RE = /^[a-zA-Z][a-zA-Z0-9_]{0,63}$/;
/** Most exact extra hosts one extras setting may hold. */
export const MAX_EXTRA_HOSTS = 16;

const HOST_CHARS_RE = /^[a-z0-9.-]{1,253}$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * The shape every host must have before the owner-host rule runs: a string of at most 253 characters, lowercase ASCII
 * letters, digits, hyphens and dots only (so no uppercase, userinfo, port, brackets, IPv6 or non-ASCII), at least two
 * labels, each 1 to 63 characters with no leading or trailing hyphen (so no empty label and no trailing dot).
 */
export function hostShapeOk(host: unknown): host is string {
  if (typeof host !== 'string' || !regExpTest(HOST_CHARS_RE, host)) return false;
  const labels = host.split('.');
  return labels.length >= 2 && labels.every((l) => regExpTest(LABEL_RE, l));
}

/** The shape above plus the owner-host rule (SEC-77): no IP literal in any spelling, not forbidden, URL-parser stable. */
export function hostAcceptable(host: unknown, publicHostname: string): 'host_malformed' | 'host_forbidden' | null {
  if (!hostShapeOk(host)) return 'host_malformed';
  const c = checkOwnerHost(host, publicHostname);
  return c === null ? null : c === 'host_forbidden' ? 'host_forbidden' : 'host_malformed';
}

/** One compiled host declaration. */
export type CompiledHost =
  | { readonly kind: 'fixed'; readonly host: string }
  | { readonly kind: 'pattern'; readonly label: CompiledPattern; readonly suffix: string }
  | { readonly kind: 'setting'; readonly setting: string };

export type HostDeclResult =
  | { readonly ok: true; readonly host: CompiledHost }
  | { readonly ok: false; readonly code: HostProblemCode; readonly pattern?: PatternProblemCode };

/**
 * Compiles one `HostDecl`: exactly one of {fixed}, {labels, suffix}, {setting}, with no other key. A fixed name and a
 * suffix pass the shape and owner-host rules; a suffix has at least two labels; a label pattern compiles in the label
 * dialect (one label: no dot, escaped or not; no negated class; no top-level alternation; cannot match empty).
 */
export function compileHostDecl(h: HostDecl | unknown, publicHostname: string): HostDeclResult {
  if (h === null || typeof h !== 'object' || isArray(h)) return hostFail('host_decl_invalid');
  const keys = objectKeys(h).filter((k) => (h as Record<string, unknown>)[k] !== undefined).sort().join(',');
  const r = h as Record<string, unknown>;
  if (keys === 'fixed') {
    const c = hostAcceptable(r.fixed, publicHostname);
    if (c !== null) return hostFail(c === 'host_forbidden' ? 'host_fixed_forbidden' : 'host_fixed_invalid');
    return freeze({ ok: true, host: freeze({ kind: 'fixed', host: r.fixed as string }) });
  }
  if (keys === 'labels,suffix') {
    if (typeof r.suffix !== 'string') return hostFail('host_suffix_invalid');
    if (r.suffix.split('.').length < 2) return hostFail('host_suffix_too_short');
    const c = hostAcceptable(r.suffix, publicHostname);
    if (c !== null) return hostFail(c === 'host_forbidden' ? 'host_suffix_forbidden' : 'host_suffix_invalid');
    const p = compilePattern(r.labels, 'label');
    if (!p.ok) return freeze({ ok: false, code: 'host_label_pattern_invalid', pattern: p.code });
    return freeze({ ok: true, host: freeze({ kind: 'pattern', label: p.pattern, suffix: r.suffix }) });
  }
  if (keys === 'setting') {
    if (typeof r.setting !== 'string' || !regExpTest(SETTING_NAME_RE, r.setting)) return hostFail('host_setting_name_invalid');
    return freeze({ ok: true, host: freeze({ kind: 'setting', setting: r.setting }) });
  }
  return hostFail('host_decl_invalid');
}
function hostFail(code: HostProblemCode): HostDeclResult {
  return freeze({ ok: false, code });
}

/** A per-binding host set: exact names (fixed, from settings, extras) and label patterns under literal suffixes. */
export interface HostSet {
  /** The entry host: where a request without `host` goes. */
  readonly entry: string;
  /** Every exact name a request may select (the entry host included), sorted. */
  readonly exact: readonly string[];
  /** The label patterns, each matching exactly one label in front of its suffix. */
  readonly patterns: readonly { readonly label: CompiledPattern; readonly suffix: string }[];
  readonly publicHostname: string;
}

function ownSetting(settings: unknown, name: string): unknown {
  if (settings === null || typeof settings !== 'object') return undefined;
  return hasOwnProperty(settings, name) ? (settings as Record<string, unknown>)[name] : undefined;
}

/** Longest URL a host setting may hold (the config model's `root` limit). */
const MAX_SETTING_URL = 2048;
/** Printable ASCII only: no control character, space or non-ASCII anywhere in a URL-valued setting. */
const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;

/**
 * The host a setting value names. A value starting `https://` is a URL: it passes the config model's own owner-URL rule
 * (`checkOwnerUrl`: https only, no userinfo, no port, no query or fragment, owner-host rule on the host), is printable
 * ASCII of at most 2048 characters, and its host (the text between `https://` and the first `/`) then passes the shape and
 * owner-host rules like a fixed name. Any other value is a bare hostname and passes those rules directly (so `http://…`,
 * a port, an IP literal or any other spelling fails). A path in the URL is ignored. Closed codes; the value is never echoed.
 * With `form` 'bare' (an IMAP or SMTP host: the config model's imapHost/smtpHost are bare names), there is no URL form:
 * an `https://` value is just a malformed hostname (host_setting_invalid).
 */
function settingHost(v: unknown, publicHostname: string, form: 'bare' | 'bare_or_url'): { ok: true; host: string } | { ok: false; code: HostProblemCode } {
  let host: unknown = v;
  if (form === 'bare_or_url' && typeof v === 'string' && v.startsWith('https://')) {
    if (v.length > MAX_SETTING_URL || !regExpTest(PRINTABLE_ASCII_RE, v)) return { ok: false, code: 'host_setting_invalid' };
    const u = checkOwnerUrl(v, publicHostname);
    if (u !== null) return { ok: false, code: u === 'host_forbidden' ? 'host_setting_forbidden' : 'host_setting_invalid' };
    host = v.slice('https://'.length).split('/', 1)[0];
  }
  const c = hostAcceptable(host, publicHostname);
  if (c !== null) return { ok: false, code: c === 'host_forbidden' ? 'host_setting_forbidden' : 'host_setting_invalid' };
  return { ok: true, host: host as string };
}

/** Resolves one host to an exact name with the binding's settings (fixed and setting kinds only). */
function resolveExact(h: CompiledHost, settings: unknown, publicHostname: string,
  form: 'bare' | 'bare_or_url' = 'bare_or_url'): { ok: true; host: string } | { ok: false; code: HostProblemCode } {
  if (h.kind === 'fixed') return { ok: true, host: h.host };
  if (h.kind !== 'setting') return { ok: false, code: 'host_decl_invalid' };
  const v = ownSetting(settings, h.setting);
  if (v === undefined) return { ok: false, code: 'host_setting_missing' };
  return settingHost(v, publicHostname, form);
}

export type MailHostResult = { readonly ok: true; readonly host: string } | { readonly ok: false; readonly code: HostProblemCode };

/**
 * Binds an IMAP or SMTP host (never a pattern: compile refuses that): a fixed name, or a setting that holds a BARE
 * hostname only. There is no URL form at bind time, as there is none in the config model (imapHost/smtpHost): a value
 * such as `https://imap.example.org` fails with host_setting_invalid. The resolved name passes the shape and owner-host
 * rules; closed codes, the value is never echoed. Same result as bindHostSet(h, [], null, …).set.entry otherwise.
 */
export function bindMailHost(h: CompiledHost, settings: unknown, publicHostname: string): MailHostResult {
  const r = resolveExact(h, settings, publicHostname, 'bare');
  return r.ok ? freeze({ ok: true, host: r.host }) : freeze({ ok: false, code: r.code });
}

export type HostSetResult = { readonly ok: true; readonly set: HostSet } | { readonly ok: false; readonly code: HostProblemCode };

/**
 * Binds an endpoint's compiled hosts to the binding's validated settings. The entry host is fixed or a setting (never a
 * pattern: compile refuses that); `also` hosts may be any kind; the extras setting, when present, is an array of at most
 * MAX_EXTRA_HOSTS exact names. Every resolved name passes the shape and owner-host rules. Fails closed: any bad value
 * yields no set.
 */
export function bindHostSet(entry: CompiledHost, also: readonly CompiledHost[], extrasSetting: string | null, settings: unknown,
  publicHostname: string): HostSetResult {
  const e = resolveExact(entry, settings, publicHostname);
  if (!e.ok) return freeze({ ok: false, code: e.code });
  const exact = setAdd(newSet<string>(), e.host);
  const patterns: { label: CompiledPattern; suffix: string }[] = [];
  for (const h of also) {
    if (h.kind === 'pattern') {
      patterns.push(freeze({ label: h.label, suffix: h.suffix }));
      continue;
    }
    const r = resolveExact(h, settings, publicHostname);
    if (!r.ok) return freeze({ ok: false, code: r.code });
    setAdd(exact, r.host);
  }
  if (extrasSetting !== null) {
    const v = ownSetting(settings, extrasSetting);
    if (v !== undefined) {
      if (!isArray(v)) return freeze({ ok: false, code: 'host_extras_invalid' });
      if (v.length > MAX_EXTRA_HOSTS) return freeze({ ok: false, code: 'host_extras_too_many' });
      for (const x of v as unknown[]) {
        const c = hostAcceptable(x, publicHostname);
        if (c !== null) return freeze({ ok: false, code: c === 'host_forbidden' ? 'host_setting_forbidden' : 'host_extras_invalid' });
        setAdd(exact, x as string);
      }
    }
  }
  const set: HostSet = freeze({
    entry: e.host, exact: freeze([...exact].sort()), patterns: freeze(patterns), publicHostname,
  });
  return freeze({ ok: true, set });
}

/**
 * Whether `host` is in the set: an exact name, or `L.suffix` where L is ONE label (no dot), not a reserved-hyphen
 * label (`xn--…`, any `??--` prefix), matching the label pattern. Every candidate first passes the shape and owner-host
 * rules (SEC-77), so an IP literal, an uppercase or trailing-dot spelling, a port or userinfo is refused before any
 * comparison. Returns null when accepted, else the closed rule.
 */
export function matchHost(set: HostSet, host: unknown): HostRefusalRule | null {
  const c = hostAcceptable(host, set.publicHostname);
  if (c !== null) return c;
  const h = host as string;
  if (set.exact.includes(h)) return null;
  for (const p of set.patterns) {
    if (h.length <= p.suffix.length + 1 || !h.endsWith(`.${p.suffix}`)) continue;
    const label = h.slice(0, h.length - p.suffix.length - 1);
    if (label.includes('.') || !regExpTest(LABEL_RE, label) || label.slice(2, 4) === '--') continue;
    if (patternMatches(p.label, label)) return null;
  }
  return 'host_not_declared';
}
