// Line-preserving vCard 3.0 reader/editor (DESIGN §9.8, §12 D-3). No Workers-runtime module imports.
//
// A card is kept as a list of logical lines. Every line read from the server keeps its exact original text (`raw`,
// including folding and its line terminator), so a line the bridge does not touch is written back byte-for-byte.
// New or changed lines are rendered in Apple style and folded at 75 octets (never inside a UTF-8 sequence) with CRLF.
//
// Injection safety: the bridge never writes raw text from the model. Values go through `escapeText` (which turns every
// CR/LF into the two characters `\n`, and escapes `\`, `,` and `;`), and `renderLine` only accepts group, property and
// parameter names/values from fixed character sets (the callers use fixed tables). A rendered line is asserted to
// contain no CR or LF before it is folded.
import { BridgeError } from '../../core/errors';

/** One parameter. `name` is null for a bare (vCard 2.1-style) value such as `;HOME`. Values are kept as written. */
export interface VParam { name: string | null; values: string[] }

export interface VLine {
  /** Group prefix as written (e.g. 'item1'), or null. */
  group: string | null;
  /** Property name as written (original casing). Empty for an unparseable line. */
  name: string;
  params: VParam[];
  /** The value in its escaped (on-the-wire) form, unfolded. */
  value: string;
  /** Exact original text including folding and terminator; null for a line created by the editor. */
  raw: string | null;
  /** False when the line could not be parsed (kept only as raw text). */
  ok: boolean;
}

const NAME_RE = /^[A-Za-z0-9-]+$/;
const GROUP_RE = /^[A-Za-z0-9-]+$/;
const PARAM_VALUE_RE = /^[A-Za-z0-9._-]+$/;
const FOLD_FIRST = 75;
const FOLD_NEXT = 74;   // plus the leading space = 75 octets

// ---------------------------------------------------------------------------------------------
// Escaping

/** vCard 3.0 TEXT escaping: `\` → `\\`, newline (CRLF, CR or LF) → `\n`, `,` → `\,`, `;` → `\;`. */
export function escapeText(s: string): string {
  return s.replace(/\\/g, '\\\\').replace(/\r\n|\r|\n/g, '\\n').replace(/,/g, '\\,').replace(/;/g, '\\;');
}

/** Reverses TEXT escaping: `\n`/`\N` → newline, `\x` → `x` for any other character. */
export function unescapeText(s: string): string {
  return s.replace(/\\(.)/gs, (_m, c: string) => (c === 'n' || c === 'N' ? '\n' : c));
}

/** Splits an escaped value on unescaped `sep` (';' for N/ADR/ORG, ',' for lists); components stay escaped. */
export function splitEscaped(value: string, sep: ';' | ','): string[] {
  const out: string[] = [];
  let cur = '';
  for (let i = 0; i < value.length; i++) {
    const ch = value[i]!;
    if (ch === '\\' && i + 1 < value.length) {
      cur += ch + value[i + 1]!;
      i++;
    } else if (ch === sep) {
      out.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  out.push(cur);
  return out;
}

/** Splits on unescaped `sep` and unescapes each component. */
export function components(value: string, sep: ';' | ',' = ';'): string[] {
  return splitEscaped(value, sep).map(unescapeText);
}

// ---------------------------------------------------------------------------------------------
// Parsing

/** Splits text into physical lines, each keeping its terminator (CRLF, LF or CR). */
function physicalLines(text: string): string[] {
  const out: string[] = [];
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 13) {
      const end = text.charCodeAt(i + 1) === 10 ? i + 2 : i + 1;
      out.push(text.slice(start, end));
      start = end;
      i = end - 1;
    } else if (c === 10) {
      out.push(text.slice(start, i + 1));
      start = i + 1;
    }
  }
  if (start < text.length) out.push(text.slice(start));
  return out;
}

function stripTerminator(l: string): string {
  return l.replace(/(?:\r\n|\n|\r)$/, '');
}

/** Parses one unfolded content line. Returns null when it does not follow `[group.]name *(;param) : value`. */
export function parseContentLine(s: string): Omit<VLine, 'raw' | 'ok'> | null {
  const m = /^(?:([A-Za-z0-9-]+)\.)?([A-Za-z0-9-]+)(?=[;:])/.exec(s);
  if (m === null) return null;
  const group = m[1] ?? null;
  const name = m[2]!;
  let i = m[0].length;
  const params: VParam[] = [];
  while (s[i] === ';') {
    i++;
    const pm = /^[A-Za-z0-9-]+/.exec(s.slice(i));
    if (pm === null) return null;
    const pname = pm[0];
    i += pname.length;
    if (s[i] !== '=') {
      params.push({ name: null, values: [pname] });
      continue;
    }
    i++;
    const values: string[] = [];
    for (;;) {
      if (s[i] === '"') {
        const close = s.indexOf('"', i + 1);
        if (close < 0) return null;
        values.push(s.slice(i + 1, close));
        i = close + 1;
      } else {
        let j = i;
        while (j < s.length && s[j] !== ';' && s[j] !== ':' && s[j] !== ',' && s[j] !== '"') j++;
        values.push(s.slice(i, j));
        i = j;
      }
      if (s[i] === ',') {
        i++;
        continue;
      }
      break;
    }
    params.push({ name: pname, values });
  }
  if (s[i] !== ':') return null;
  return { group, name, params, value: s.slice(i + 1) };
}

/** Parses vCard text into logical lines (unfolding continuation lines that start with a space or a tab). */
export function parseLines(text: string): VLine[] {
  const out: VLine[] = [];
  let rawAcc: string | null = null;
  let unfolded = '';
  const flush = (): void => {
    if (rawAcc === null) return;
    const parsed = unfolded.length > 0 ? parseContentLine(unfolded) : null;
    out.push(parsed === null
      ? { group: null, name: '', params: [], value: unfolded, raw: rawAcc, ok: false }
      : { ...parsed, raw: rawAcc, ok: true });
    rawAcc = null;
    unfolded = '';
  };
  for (const pl of physicalLines(text)) {
    const content = stripTerminator(pl);
    if (rawAcc !== null && (content.startsWith(' ') || content.startsWith('\t'))) {
      rawAcc += pl;
      unfolded += content.slice(1);
      continue;
    }
    flush();
    rawAcc = pl;
    unfolded = content;
  }
  flush();
  return out;
}

const PHOTO_START_RE = /^(?:[A-Za-z0-9-]+\.)?PHOTO[;:]/i;

/** Removes PHOTO lines (in any group) with their continuation lines. Used only before parsing for the index. */
export function stripPhoto(text: string): string {
  let out = '';
  let skipping = false;
  for (const pl of physicalLines(text)) {
    if (skipping && (pl.startsWith(' ') || pl.startsWith('\t'))) continue;
    skipping = PHOTO_START_RE.test(pl);
    if (!skipping) out += pl;
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// Rendering

const utf8 = new TextEncoder();

/** Folds one logical line (no terminator) at 75 octets, never inside a UTF-8 sequence; returns it with CRLF. */
export function foldLine(line: string): string {
  if (/[\r\n]/.test(line)) throw new BridgeError('internal');
  const parts: string[] = [];
  let cur = '';
  let curBytes = 0;
  let limit = FOLD_FIRST;
  for (const cp of line) {
    const n = utf8.encode(cp).byteLength;
    if (curBytes + n > limit && cur.length > 0) {
      parts.push(cur);
      cur = '';
      curBytes = 0;
      limit = FOLD_NEXT;
    }
    cur += cp;
    curBytes += n;
  }
  parts.push(cur);
  return `${parts.join('\r\n ')}\r\n`;
}

/**
 * Renders a new line. `group`, `name`, parameter names and parameter values must come from fixed tables
 * (checked against strict character sets); `value` must already be escaped and free of CR/LF.
 */
export function renderLine(l: { group: string | null; name: string; params: VParam[]; value: string }): string {
  if (l.group !== null && !GROUP_RE.test(l.group)) throw new BridgeError('internal');
  if (!NAME_RE.test(l.name)) throw new BridgeError('internal');
  let s = l.group === null ? l.name : `${l.group}.${l.name}`;
  for (const p of l.params) {
    if (p.values.length === 0 || p.values.some((v) => !PARAM_VALUE_RE.test(v))) throw new BridgeError('internal');
    if (p.name === null) {
      if (p.values.length !== 1) throw new BridgeError('internal');
      s += `;${p.values[0]!}`;
    } else {
      if (!NAME_RE.test(p.name)) throw new BridgeError('internal');
      s += `;${p.name}=${p.values.join(',')}`;
    }
  }
  if (/[\r\n]/.test(l.value)) throw new BridgeError('internal');
  return foldLine(`${s}:${l.value}`);
}

/** A new (unrendered) line. */
export function newLine(name: string, value: string, params: VParam[] = [], group: string | null = null): VLine {
  return { group, name, params, value, raw: null, ok: true };
}

// ---------------------------------------------------------------------------------------------
// Document

const upper = (s: string): string => s.toUpperCase();

/** A parsed card with editing helpers. Untouched lines keep their `raw` text. */
export class VCardDoc {
  lines: VLine[];

  private constructor(lines: VLine[]) {
    this.lines = lines;
  }

  static parse(text: string): VCardDoc {
    return new VCardDoc(parseLines(text));
  }

  toString(): string {
    let out = '';
    for (const l of this.lines) out += l.raw ?? renderLine(l);
    return out;
  }

  /** Parsed lines with this property name (case-insensitive), in order, in any group. */
  find(name: string): VLine[] {
    const n = upper(name);
    return this.lines.filter((l) => l.ok && upper(l.name) === n);
  }

  first(name: string): VLine | null {
    return this.find(name)[0] ?? null;
  }

  /** Lines that share `line`'s group (excluding `line` itself). */
  siblings(line: VLine): VLine[] {
    if (line.group === null) return [];
    const g = upper(line.group);
    return this.lines.filter((l) => l !== line && l.ok && l.group !== null && upper(l.group) === g);
  }

  /** The unescaped X-ABLabel value of `line`'s group, or null. */
  abLabel(line: VLine): string | null {
    const lab = this.siblings(line).find((l) => upper(l.name) === 'X-ABLABEL');
    return lab === undefined ? null : unescapeText(lab.value);
  }

  /** Index of the END:VCARD line of the (single) card. */
  endIndex(): number {
    for (let i = this.lines.length - 1; i >= 0; i--) {
      const l = this.lines[i]!;
      if (l.ok && l.group === null && upper(l.name) === 'END' && upper(l.value.trim()) === 'VCARD') return i;
    }
    return -1;
  }

  /**
   * Checks the card can be edited safely: exactly one BEGIN:VCARD (the first parsed line) and one END:VCARD
   * (the last parsed line), and VERSION 3.0. Anything else → unsupported{reason:'vcard_invalid'}.
   */
  assertEditable(): void {
    const parsed = this.lines.filter((l) => l.ok);
    const isBegin = (l: VLine): boolean => l.group === null && upper(l.name) === 'BEGIN' && upper(l.value.trim()) === 'VCARD';
    const isEnd = (l: VLine): boolean => l.group === null && upper(l.name) === 'END' && upper(l.value.trim()) === 'VCARD';
    const bad = (): never => { throw new BridgeError('unsupported', { reason: 'vcard_invalid' }); };
    if (parsed.length < 2 || !isBegin(parsed[0]!) || !isEnd(parsed[parsed.length - 1]!)) bad();
    if (parsed.filter((l) => upper(l.name) === 'BEGIN' || upper(l.name) === 'END').length !== 2) bad();
    const version = this.find('VERSION');
    if (version.length !== 1 || version[0]!.value.trim() !== '3.0') bad();
    // Unparseable lines inside the card would be kept verbatim; refuse instead of guessing what they mean.
    const begin = this.lines.indexOf(parsed[0]!);
    const end = this.lines.indexOf(parsed[parsed.length - 1]!);
    for (let i = begin; i <= end; i++) {
      const l = this.lines[i]!;
      if (!l.ok && stripTerminator(l.raw ?? '').trim().length > 0) bad();
    }
  }

  /** Inserts lines just before END:VCARD. */
  insertBeforeEnd(lines: VLine[]): void {
    const end = this.endIndex();
    if (end < 0) throw new BridgeError('unsupported', { reason: 'vcard_invalid' });
    this.lines.splice(end, 0, ...lines);
  }

  /** Replaces `old` with `next` in place. */
  replace(old: VLine, next: VLine): void {
    const i = this.lines.indexOf(old);
    if (i < 0) throw new BridgeError('internal');
    this.lines[i] = next;
  }

  /** Removes lines; a grouped line also takes its X-ABLabel / X-ABADR siblings with it. */
  remove(lines: Iterable<VLine>): void {
    const drop = new Set<VLine>();
    for (const l of lines) {
      drop.add(l);
      for (const s of this.siblings(l)) {
        const n = upper(s.name);
        if (n === 'X-ABLABEL' || n === 'X-ABADR') drop.add(s);
      }
    }
    this.lines = this.lines.filter((l) => !drop.has(l));
  }

  /** One more than the highest `itemN` group number in the card. */
  nextItemNumber(): number {
    let max = 0;
    for (const l of this.lines) {
      if (!l.ok || l.group === null) continue;
      const m = /^item(\d{1,6})$/i.exec(l.group);
      if (m !== null) max = Math.max(max, Number(m[1]));
    }
    return max + 1;
  }
}
Object.freeze(VCardDoc); // the static `parse` must not be replaceable by an importer (the prototype object is not frozen here)

/** All TYPE values of a line (from `TYPE=a,b`, repeated `type=` params, and bare params), uppercased. */
export function typeValues(l: VLine): string[] {
  const out: string[] = [];
  for (const p of l.params) {
    if (p.name === null || upper(p.name) === 'TYPE') for (const v of p.values) out.push(upper(v.trim()));
  }
  return out;
}

/** The first value of a named parameter (case-insensitive), or null. */
export function paramValue(l: VLine, name: string): string | null {
  const n = upper(name);
  for (const p of l.params) if (p.name !== null && upper(p.name) === n) return p.values[0] ?? '';
  return null;
}
