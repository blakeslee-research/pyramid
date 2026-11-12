// IMAP response reader and parser (DESIGN §9.1 "Parser"). Tolerant of unknown and malformed untagged responses,
// strict about resources:
//  - a line ≤ maxLineBytes (64 KiB); only a `* SEARCH` line read while a UID SEARCH is outstanding may reach the
//    larger search cap (over it → too_large{reason:'search_result'});
//  - a data line ending in `{n}`/`{n+}` continues after exactly n literal bytes (n ≤ maxLiteralBytes); status
//    responses (OK/NO/BAD/BYE/PREAUTH) and '+' continuations carry free text, so a trailing `{n}` there is text;
//  - one response ≤ maxResponseBytes, ≤ 256 literals, ≤ 10,000 tokens, list nesting ≤ 32;
//  - SEARCH data goes from the line bytes straight into a bounded top-K heap; it is never tokenized.
// Every limit produces a typed BridgeError; nothing waits without the caller's deadline.
import { BridgeError } from '../../core/errors';
import type { StreamReader } from '../../core/transport';

export type Token =
  | { readonly type: 'atom'; readonly value: string }
  | { readonly type: 'number'; readonly value: number; readonly raw: string }
  | { readonly type: 'string'; readonly value: Uint8Array; readonly literal: boolean }
  | { readonly type: 'nil' }
  | { readonly type: 'list'; readonly items: readonly Token[] };

export type ResponseKind = 'OK' | 'NO' | 'BAD' | 'BYE' | 'PREAUTH' | 'CAPABILITY' | 'LIST' | 'STATUS' | 'SEARCH'
  | 'FETCH' | 'EXISTS' | 'EXPUNGE' | 'FLAGS' | 'OTHER';

export interface ResponseCode { readonly name: string; readonly args: readonly Token[] }

export interface ImapResponse {
  /** '*' untagged, '+' continuation request, otherwise the command tag. */
  readonly tag: string;
  readonly kind: ResponseKind;
  /** The message number of `* <num> FETCH|EXISTS|…`. */
  readonly num?: number;
  /** For kind OTHER: the uppercased keyword (e.g. 'ENABLED', 'RECENT'). */
  readonly keyword?: string;
  /** Status responses: the bracketed response code, e.g. { name: 'UIDVALIDITY', args: [3857529045] }. */
  readonly code?: ResponseCode;
  /** CAPABILITY/LIST/STATUS/FLAGS: the tokens after the keyword; FETCH: [list]; SEARCH: [] (numbers go to a TopK). */
  readonly data: readonly Token[];
  /** An untagged response (or SEARCH data) that could not be parsed; the client ignores it or fails the search. */
  readonly malformed?: true;
}

/** One logical response as read: `lines[i]` (without CRLF) is followed by `literals[i]`. */
export interface RawResponse { readonly lines: readonly Uint8Array[]; readonly literals: readonly Uint8Array[] }

export const MAX_TOKENS = 10_000;
export const MAX_DEPTH = 32;
export const MAX_LITERALS = 256;
/** Largest top-K a search may keep (limit + 1). */
export const MAX_TOP_K = 10_001;
const UID_MAX = 4_294_967_295;

const SP = 0x20;
const TAB = 0x09;
const DQ = 0x22;
const LP = 0x28;
const RP = 0x29;
const STAR = 0x2a;
const PLUS = 0x2b;
const LB = 0x5b;
const BACKSLASH = 0x5c;
const RB = 0x5d;
const LBRACE = 0x7b;
const RBRACE = 0x7d;

const utf8 = new TextDecoder('utf-8');
const encoder = new TextEncoder();

const malformed = (): BridgeError => new BridgeError('upstream_unavailable', { reason: 'malformed_response' });
const tooLarge = (reason: string): BridgeError => new BridgeError('too_large', { reason });

function latin1(bytes: Uint8Array, from: number, to: number): string {
  let s = '';
  for (let i = from; i < to; i++) s += String.fromCharCode(bytes[i]!);
  return s;
}

// ----- Tokenizer -----

class Scanner {
  seg = 0;
  pos = 0;
  tokens = 0;

  constructor(readonly raw: RawResponse) {}

  get line(): Uint8Array {
    return this.raw.lines[this.seg]!;
  }

  get lastSeg(): boolean {
    return this.seg >= this.raw.lines.length - 1;
  }

  peek(): number {
    const l = this.line;
    return this.pos < l.length ? l[this.pos]! : -1;
  }

  skipSpaces(): void {
    const l = this.line;
    while (this.pos < l.length && (l[this.pos] === SP || l[this.pos] === TAB)) this.pos++;
  }

  /** Bytes up to a space, '[' or '(' (tags and keywords). */
  word(): string {
    const l = this.line;
    const start = this.pos;
    while (this.pos < l.length) {
      const b = l[this.pos]!;
      if (b === SP || b === TAB || b === LB || b === LP) break;
      this.pos++;
    }
    return latin1(l, start, this.pos);
  }

  count(): void {
    if (++this.tokens > MAX_TOKENS) throw malformed();
  }
}

/** Index of the ']' matching the '[' at `open` on this line (quoted strings skipped), or -1. */
function bracketEnd(line: Uint8Array, open: number): number {
  let depth = 0;
  for (let i = open; i < line.length; i++) {
    const b = line[i]!;
    if (b === DQ) {
      i++;
      while (i < line.length && line[i] !== DQ) i += line[i] === BACKSLASH ? 2 : 1;
      if (i >= line.length) return -1;
      continue;
    }
    if (b === LBRACE) return -1;
    if (b === LB) depth++;
    else if (b === RB && --depth === 0) return i;
  }
  return -1;
}

function readQuoted(sc: Scanner): Token {
  const line = sc.line;
  let i = sc.pos + 1;
  const out: number[] = [];
  for (;;) {
    if (i >= line.length) throw malformed();   // a quoted string cannot span lines
    const b = line[i]!;
    if (b === DQ) break;
    if (b === 0) throw malformed();
    if (b === BACKSLASH) {
      i++;
      if (i >= line.length) throw malformed();
    }
    out.push(line[i]!);
    i++;
  }
  sc.pos = i + 1;
  return { type: 'string', value: Uint8Array.from(out), literal: false };
}

function readLiteral(sc: Scanner): Token {
  const line = sc.line;
  let i = sc.pos + 1;
  let value = 0;
  let digits = 0;
  while (i < line.length && line[i]! >= 0x30 && line[i]! <= 0x39) {
    value = value * 10 + (line[i]! - 0x30);
    i++;
    digits++;
  }
  if (digits === 0 || digits > 10) throw malformed();
  if (line[i] === PLUS) i++;
  // The marker must end this line, and the reader must have read its literal.
  if (line[i] !== RBRACE || i + 1 !== line.length || sc.lastSeg) throw malformed();
  const lit = sc.raw.literals[sc.seg];
  if (lit === undefined || lit.byteLength !== value) throw malformed();
  sc.seg++;
  sc.pos = 0;
  return { type: 'string', value: lit, literal: true };
}

function readAtom(sc: Scanner, codeMode: boolean): Token {
  const line = sc.line;
  const start = sc.pos;
  let i = start;
  while (i < line.length) {
    const b = line[i]!;
    if (b === SP || b === TAB || b === LP || b === RP || b === DQ || b === LBRACE) break;
    if (b < 0x20 || b === 0x7f) throw malformed();
    if (b === RB && codeMode) break;
    if (b === LB && !codeMode) {
      // A section such as BODY[HEADER.FIELDS (FROM TO)] stays one atom (spaces and parens included).
      const end = bracketEnd(line, i);
      if (end > 0) {
        i = end + 1;
        continue;
      }
    }
    i++;
  }
  if (i === start) throw malformed();
  sc.pos = i;
  const text = utf8.decode(line.subarray(start, i));
  if (/^\d{1,15}$/.test(text)) return { type: 'number', value: Number(text), raw: text };
  if (text.toUpperCase() === 'NIL') return { type: 'nil' };
  return { type: 'atom', value: text };
}

/**
 * Tokens up to the end of the response (or, in code mode, up to a top-level ']', which is left unconsumed).
 * Unbalanced parentheses, nesting deeper than MAX_DEPTH, more than MAX_TOKENS tokens, an unterminated quoted string,
 * a stray '{' or a control character → upstream_unavailable{reason:'malformed_response'}.
 */
function parseTokens(sc: Scanner, codeMode = false): Token[] {
  const root: Token[] = [];
  const stack: Token[][] = [root];
  for (;;) {
    sc.skipSpaces();
    const b = sc.peek();
    if (b === -1) {
      if (!sc.lastSeg || stack.length !== 1 || codeMode) throw malformed();
      return root;
    }
    const top = stack[stack.length - 1]!;
    if (b === RB && codeMode && stack.length === 1) return root;
    if (b === RP) {
      if (stack.length === 1) throw malformed();
      stack.pop();
      sc.pos++;
      continue;
    }
    sc.count();
    if (b === LP) {
      const items: Token[] = [];
      top.push({ type: 'list', items });
      stack.push(items);
      if (stack.length > MAX_DEPTH) throw malformed();
      sc.pos++;
      continue;
    }
    if (b === DQ) top.push(readQuoted(sc));
    else if (b === LBRACE) top.push(readLiteral(sc));
    else top.push(readAtom(sc, codeMode));
  }
}

/** The optional `[NAME args]` after a status word. A code whose arguments do not parse keeps its name only. */
function parseCode(sc: Scanner): ResponseCode | undefined {
  sc.skipSpaces();
  if (sc.peek() !== LB) return undefined;
  sc.pos++;
  const line = sc.line;
  const start = sc.pos;
  while (sc.pos < line.length) {
    const b = line[sc.pos]!;
    if (b <= SP || b === RB || b === LP || b === RP || b === DQ || b === LBRACE || b >= 0x7f) break;
    sc.pos++;
  }
  const name = latin1(line, start, sc.pos).toUpperCase();
  if (name.length === 0) return undefined;
  try {
    const args = parseTokens(sc, true);
    return sc.peek() === RB ? { name, args } : { name, args: [] };
  } catch {
    return { name, args: [] };
  }
}

const NUMBERED_KINDS: Readonly<Record<string, ResponseKind>> = { EXISTS: 'EXISTS', EXPUNGE: 'EXPUNGE' };
const DATA_KINDS: ReadonlySet<string> = new Set(['CAPABILITY', 'LIST', 'STATUS', 'FLAGS']);
const UNTAGGED_STATUS: ReadonlySet<string> = new Set(['OK', 'NO', 'BAD', 'BYE', 'PREAUTH']);
const TAGGED_STATUS: ReadonlySet<string> = new Set(['OK', 'NO', 'BAD']);

function parseUntagged(sc: Scanner): ImapResponse {
  const first = sc.word();
  if (/^\d+$/.test(first)) {
    if (first.length > 10) throw malformed();
    const num = Number(first);
    sc.skipSpaces();
    const keyword = sc.word().toUpperCase();
    if (keyword === 'FETCH') {
      const data = parseTokens(sc);
      if (data.length !== 1 || data[0]!.type !== 'list') throw malformed();
      return { tag: '*', kind: 'FETCH', num, data };
    }
    const kind = NUMBERED_KINDS[keyword];
    return kind !== undefined ? { tag: '*', kind, num, data: [] } : { tag: '*', kind: 'OTHER', num, keyword, data: [] };
  }
  const keyword = first.toUpperCase();
  if (UNTAGGED_STATUS.has(keyword)) {
    const code = parseCode(sc);
    const kind = keyword as ResponseKind;
    return code !== undefined ? { tag: '*', kind, code, data: [] } : { tag: '*', kind, data: [] };
  }
  if (DATA_KINDS.has(keyword)) return { tag: '*', kind: keyword as ResponseKind, data: parseTokens(sc) };
  // SEARCH numbers are streamed by readResponse; anything else unknown is ignored without tokenizing it.
  if (keyword === 'SEARCH') return { tag: '*', kind: 'SEARCH', data: [] };
  return { tag: '*', kind: 'OTHER', keyword, data: [] };
}

/** Parses one logical response. Malformed → upstream_unavailable{reason:'malformed_response'}. */
export function parseResponse(raw: RawResponse): ImapResponse {
  if (raw.lines.length === 0 || raw.literals.length !== raw.lines.length - 1) throw malformed();
  const sc = new Scanner(raw);
  const tag = sc.word();
  if (tag.length === 0) throw malformed();
  if (tag === '+') return { tag: '+', kind: 'OTHER', data: [] };
  sc.skipSpaces();
  if (tag === '*') return parseUntagged(sc);
  const status = sc.word().toUpperCase();
  if (!TAGGED_STATUS.has(status)) throw malformed();
  const code = parseCode(sc);
  const kind = status as ResponseKind;
  return code !== undefined ? { tag, kind, code, data: [] } : { tag, kind, data: [] };
}

// ----- SEARCH top-K -----

/** Keeps the k highest distinct numbers pushed (a bounded min-heap); `seen` counts every push. */
export class TopK {
  private readonly heap: number[] = [];
  private readonly members = new Set<number>();
  private pushed = 0;

  constructor(readonly k: number) {
    if (!Number.isInteger(k) || k < 1 || k > MAX_TOP_K) throw new BridgeError('internal');
  }

  get seen(): number {
    return this.pushed;
  }

  get size(): number {
    return this.heap.length;
  }

  push(n: number): void {
    this.pushed++;
    if (this.members.has(n)) return;
    const h = this.heap;
    if (h.length < this.k) {
      h.push(n);
      this.members.add(n);
      this.up(h.length - 1);
      return;
    }
    if (n <= h[0]!) return;
    this.members.delete(h[0]!);
    h[0] = n;
    this.members.add(n);
    this.down(0);
  }

  /** The kept numbers, highest first. */
  descending(): number[] {
    return [...this.heap].sort((a, b) => b - a);
  }

  private up(i: number): void {
    const h = this.heap;
    while (i > 0) {
      const p = (i - 1) >> 1;
      if (h[p]! <= h[i]!) return;
      [h[p], h[i]] = [h[i]!, h[p]!];
      i = p;
    }
  }

  private down(i: number): void {
    const h = this.heap;
    for (;;) {
      const l = 2 * i + 1;
      const r = l + 1;
      let m = i;
      if (l < h.length && h[l]! < h[m]!) m = l;
      if (r < h.length && h[r]! < h[m]!) m = r;
      if (m === i) return;
      [h[m], h[i]] = [h[i]!, h[m]!];
      i = m;
    }
  }
}

/**
 * Streams the numbers of a `* SEARCH` line (from byte `start`, just after the keyword) into `sink`, digit by digit.
 * Each number must be a UID (1 … 2^32-1); a trailing `(MODSEQ n)` group is ignored. Returns false when malformed.
 */
export function parseSearchData(line: Uint8Array, start: number, sink: TopK): boolean {
  let value = -1;
  let digits = 0;
  for (let i = start; i < line.length; i++) {
    const b = line[i]!;
    if (b >= 0x30 && b <= 0x39) {
      if (value < 0) {
        value = 0;
        digits = 0;
      }
      value = value * 10 + (b - 0x30);
      if (++digits > 10) return false;
      continue;
    }
    if (b === SP) {
      if (value >= 0) {
        if (value < 1 || value > UID_MAX) return false;
        sink.push(value);
        value = -1;
      }
      continue;
    }
    if (b === LP && value < 0) break;
    return false;
  }
  if (value >= 0) {
    if (value < 1 || value > UID_MAX) return false;
    sink.push(value);
  }
  return true;
}

// ----- Reader -----

type LineType = 'continuation' | 'status' | 'search' | 'data';
export interface LineClass { readonly type: LineType; readonly untagged: boolean; readonly dataStart: number }

/** Classifies a first response line by its tag and keyword (decides whether a trailing `{n}` is a literal). */
export function classifyLine(line: Uint8Array): LineClass {
  if (line[0] === PLUS) return { type: 'continuation', untagged: true, dataStart: 1 };
  let i = 0;
  while (i < line.length && line[i] !== SP) i++;
  const untagged = i === 1 && line[0] === STAR;
  let j = i;
  while (j < line.length && line[j] === SP) j++;
  let k = j;
  while (k < line.length && line[k] !== SP && line[k] !== LB) k++;
  const word = latin1(line, j, k).toUpperCase();
  if (untagged && word === 'SEARCH') return { type: 'search', untagged, dataStart: k };
  if (untagged ? UNTAGGED_STATUS.has(word) : TAGGED_STATUS.has(word)) return { type: 'status', untagged, dataStart: k };
  return { type: 'data', untagged, dataStart: k };
}

/** The n of a trailing `{n}` or `{n+}` literal marker (1–10 digits), or -1. */
export function literalMarker(line: Uint8Array): number {
  const n = line.length;
  if (n < 3 || line[n - 1] !== RBRACE) return -1;
  let i = n - 2;
  if (line[i] === PLUS) i--;
  let j = i;
  while (j >= 0 && line[j]! >= 0x30 && line[j]! <= 0x39) j--;
  const digits = i - j;
  if (digits === 0 || digits > 10 || j < 0 || line[j] !== LBRACE) return -1;
  let value = 0;
  for (let x = j + 1; x <= i; x++) value = value * 10 + (line[x]! - 0x30);
  return value;
}

export interface ReadResponseOptions {
  /** Absolute deadline (epoch ms) for the whole response. */
  deadlineAt: number;
  maxLineBytes: number;
  maxLiteralBytes: number;
  maxResponseBytes: number;
  /** Set while a UID SEARCH is outstanding: `* SEARCH` lines may reach `maxLineBytes` here and feed `sink`. */
  search?: { sink: TopK; maxLineBytes: number };
}

export interface ReadResult { response: ImapResponse; bytes: number }

const SEARCH_RESPONSE: ImapResponse = Object.freeze({ tag: '*', kind: 'SEARCH', data: Object.freeze([]) as readonly Token[] });
const MALFORMED_SEARCH: ImapResponse = Object.freeze({
  tag: '*', kind: 'SEARCH', data: Object.freeze([]) as readonly Token[], malformed: true,
});

function isLineTooLong(e: unknown): boolean {
  return e instanceof BridgeError && e.code === 'too_large' && e.detail.reason === 'line_too_long';
}

/**
 * Reads one logical response (first line, then each literal and the line continuing after it) and parses it.
 * Stream errors propagate (EOF/timeout → upstream_unavailable); size limits → too_large; a malformed tagged response
 * → upstream_unavailable{reason:'malformed_response'}; a malformed untagged one is returned with `malformed: true`
 * (it was read completely, so the stream stays in sync). `bytes` counts every byte consumed.
 */
export async function readResponse(reader: StreamReader, o: ReadResponseOptions): Promise<ReadResult> {
  const timeout = (): number => Math.max(0, o.deadlineAt - Date.now());
  const firstCap = o.search !== undefined ? Math.max(o.search.maxLineBytes, o.maxLineBytes) : o.maxLineBytes;
  let first: Uint8Array;
  try {
    first = await reader.readLine(timeout(), firstCap);
  } catch (e) {
    throw o.search !== undefined && isLineTooLong(e) ? tooLarge('search_result') : e;
  }
  let bytes = first.byteLength + 2;
  if (first.byteLength === 0) return { response: { tag: '*', kind: 'OTHER', data: [], malformed: true }, bytes };
  const cls = classifyLine(first);
  if (cls.type === 'search' && o.search !== undefined) {
    const ok = parseSearchData(first, cls.dataStart, o.search.sink);
    return { response: ok ? SEARCH_RESPONSE : MALFORMED_SEARCH, bytes };
  }
  // Only an expected SEARCH line may use the larger cap.
  if (first.byteLength > o.maxLineBytes) throw tooLarge('line_too_long');
  if (cls.type === 'search') return { response: SEARCH_RESPONSE, bytes };   // unsolicited: ignored
  const lines: Uint8Array[] = [first];
  const literals: Uint8Array[] = [];
  if (cls.type === 'data') {
    for (let n = literalMarker(first); n >= 0; n = literalMarker(lines[lines.length - 1]!)) {
      if (n > o.maxLiteralBytes) throw tooLarge('literal_too_large');
      if (literals.length >= MAX_LITERALS || bytes + n > o.maxResponseBytes) throw tooLarge('response_too_large');
      literals.push(await reader.readExact(n, timeout()));
      bytes += n;
      const next = await reader.readLine(timeout(), o.maxLineBytes);
      bytes += next.byteLength + 2;
      if (bytes > o.maxResponseBytes) throw tooLarge('response_too_large');
      lines.push(next);
    }
  }
  try {
    return { response: parseResponse({ lines, literals }), bytes };
  } catch (e) {
    if (cls.untagged) return { response: { tag: cls.type === 'continuation' ? '+' : '*', kind: 'OTHER', data: [], malformed: true }, bytes };
    throw e;
  }
}

// ----- FETCH items and token helpers -----

/**
 * Normalizes a FETCH item name: uppercased; `BODY[HEADER.FIELDS (…)]` → `BODY[HEADER]`; a partial origin is dropped
 * (`BODY[]<0>` → `BODY[]`); `BODY.PEEK[…]` → `BODY[…]`.
 */
export function normalizeFetchKey(name: string): string {
  const up = name.toUpperCase();
  const lb = up.indexOf('[');
  if (lb < 0) return up;
  const rb = up.lastIndexOf(']');
  if (rb < lb) return up;
  const base = up.slice(0, lb) === 'BODY.PEEK' ? 'BODY' : up.slice(0, lb);
  const section = up.slice(lb + 1, rb).trim();
  if (section.startsWith('HEADER.FIELDS')) return `${base}[HEADER]`;
  return `${base}[${section}]`;
}

/**
 * The items of a FETCH response (`data` = [list]) as a map with normalized keys. Pairs are read until the first
 * name that is not an atom (the malformed tail is ignored); null when `data` is not a single list.
 */
export function fetchItems(data: readonly Token[]): Map<string, Token> | null {
  const list = data[0];
  if (data.length !== 1 || list === undefined || list.type !== 'list') return null;
  const out = new Map<string, Token>();
  const items = list.items;
  for (let i = 0; i + 1 < items.length; i += 2) {
    const k = items[i]!;
    if (k.type !== 'atom') break;
    out.set(normalizeFetchKey(k.value), items[i + 1]!);
  }
  return out;
}

/** Text of an atom, number or string token (strings decoded as UTF-8); null for NIL, lists and absence. */
export function tokenText(t: Token | undefined): string | null {
  if (t === undefined) return null;
  if (t.type === 'atom') return t.value;
  if (t.type === 'number') return t.raw;
  if (t.type === 'string') return utf8.decode(t.value);
  return null;
}

/** Bytes of a string token (an atom or number is encoded); null otherwise. */
export function tokenBytes(t: Token | undefined): Uint8Array | null {
  if (t === undefined) return null;
  if (t.type === 'string') return t.value;
  if (t.type === 'atom') return encoder.encode(t.value);
  if (t.type === 'number') return encoder.encode(t.raw);
  return null;
}

/** A number token in 1 … 2^32-1 (a UID or UIDVALIDITY), else null. */
export function tokenUint32(t: Token | undefined): number | null {
  return t !== undefined && t.type === 'number' && t.value >= 1 && t.value <= UID_MAX ? t.value : null;
}

/** A number token that is a non-negative safe integer (a count or size), else null. */
export function tokenCount(t: Token | undefined): number | null {
  return t !== undefined && t.type === 'number' && Number.isSafeInteger(t.value) && t.value >= 0 ? t.value : null;
}
