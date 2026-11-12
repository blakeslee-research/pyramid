// IMAP command builders (DESIGN §9.1 "Quoting", SEC-25). Pure: every builder validates every argument and returns the
// command's parts (text and literals) without a tag; `renderCommand` adds the tag, the literal markers and CRLF.
//
// Injection defenses:
//  - CR, LF and NUL are rejected in every string argument (and mailbox names reject every C0/C1 control);
//  - a string becomes an atom only when it matches the atom rule, which excludes the list wildcards '%' and '*' (and
//    '(', ')', '{', '"', '\', ']' and space) and is not NIL; else a quoted string when it is printable ASCII; else a
//    literal (UTF-8 bytes, announced with its exact length);
//  - mailbox names are modified UTF-7 first, so they are always printable ASCII (atom or quoted, never a literal);
//  - UIDs are validated integers (1 … 2^32-1) rendered by this module; flags come from fixed allowlists;
//  - the rendered command text is printable ASCII only, whatever a builder returned.
// Never built here: ENABLE, ID, IDLE, ESEARCH/PARTIAL, CLOSE, LOGIN, BODYSTRUCTURE, non-PEEK fetches, or a plain
// (sequence-set-less) removal command. The only removal command is the uid expunge of an explicit UID set.
import { BridgeError } from '../../core/errors';
import { encode as utf7Encode } from './utf7';

/** A command is text (printable ASCII) interleaved with literals. */
export type CommandPart = string | { readonly literal: Uint8Array };
export type Command = readonly CommandPart[];

const ATOM_RE = /^[A-Za-z0-9!#$&'+,./:;<=>?@^_`|~-]+$/;
const PRINTABLE_RE = /^[\x20-\x7e]*$/;
const CR_LF_NUL_RE = /[\r\n\u0000]/;
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/;
const TAG_RE = /^[A-Za-z0-9]{1,16}$/;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const encoder = new TextEncoder();

export const UID_MAX = 4_294_967_295;
/** Most UIDs one set may carry (the mail service sends at most 51). */
export const MAX_SET_UIDS = 1_000;
/** Longest search term accepted (the tool schema allows 200). */
export const MAX_TERM_CHARS = 1_000;
/**
 * Longest encoded mailbox name sent. Every name the client exposes is ≤ 525 UTF-8 bytes (the MessageId limit), whose
 * modified UTF-7 form is at most 1,225 chars (worst case: '&' + a 2-byte character repeated, 3 bytes → 7 chars).
 */
export const MAX_MAILBOX_WIRE_CHARS = 2_048;
/** Largest partial-fetch length requested. */
const MAX_PARTIAL_BYTES = 64 * 1024 * 1024;

const internal = (): BridgeError => new BridgeError('internal');
const invalid = (field: string): BridgeError => new BridgeError('invalid_input', { field });

/** True when `s` may be sent as an atom: the DESIGN atom rule, and not NIL (any case). */
export function isAtom(s: string): boolean {
  return ATOM_RE.test(s) && s.toUpperCase() !== 'NIL';
}

/** A quoted string; the caller guarantees printable ASCII. Escapes '\' and '"'. */
export function quoted(s: string): string {
  if (typeof s !== 'string' || !PRINTABLE_RE.test(s)) throw internal();
  return `"${s.replace(/[\\"]/g, (m) => `\\${m}`)}"`;
}

/**
 * The IMAP astring form of `s`: rejects CR, LF and NUL (`invalid_input{field}` when a field is named, else
 * `internal`), then the first that fits: an atom, a quoted string (printable ASCII), a literal (UTF-8 bytes).
 */
export function astring(s: string, field?: string): CommandPart {
  if (typeof s !== 'string' || CR_LF_NUL_RE.test(s)) throw field === undefined ? internal() : invalid(field);
  if (isAtom(s)) return s;
  if (PRINTABLE_RE.test(s)) return quoted(s);
  return { literal: encoder.encode(s) };
}

/**
 * A mailbox name argument: control characters → `invalid_input{field:'folder'}`; INBOX (any case) → `INBOX`;
 * otherwise modified UTF-7, then atom or quoted string.
 */
export function mailbox(name: string): string {
  if (typeof name !== 'string' || name.length === 0 || CONTROL_RE.test(name)) throw invalid('folder');
  if (name.toUpperCase() === 'INBOX') return 'INBOX';
  const wire = utf7Encode(name);
  if (wire.length > MAX_MAILBOX_WIRE_CHARS) throw invalid('folder');
  const part = astring(wire, 'folder');
  if (typeof part !== 'string') throw internal();   // modified UTF-7 is printable ASCII
  return part;
}

/** A positive 32-bit integer (an IMAP UID or UIDVALIDITY). */
export function isUid(n: unknown): n is number {
  return typeof n === 'number' && Number.isInteger(n) && n >= 1 && n <= UID_MAX;
}

/** A validated, sorted, de-duplicated and range-compressed UID set, e.g. `1:3,7`. Anything invalid → `internal`. */
export function uidSet(uids: readonly number[]): string {
  if (!Array.isArray(uids) || uids.length === 0 || uids.length > MAX_SET_UIDS) throw internal();
  for (const u of uids) if (!isUid(u)) throw internal();
  const sorted = [...new Set(uids)].sort((a, b) => a - b);
  const out: string[] = [];
  let start = sorted[0]!;
  let prev = start;
  for (let i = 1; i <= sorted.length; i++) {
    const u = sorted[i];
    if (u !== undefined && u === prev + 1) {
      prev = u;
      continue;
    }
    out.push(start === prev ? `${start}` : `${start}:${prev}`);
    if (u !== undefined) {
      start = u;
      prev = u;
    }
  }
  return out.join(',');
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'] as const;

function daysInMonth(year: number, month: number): number {
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  return [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1] ?? 0;
}

/** 'YYYY-MM-DD' (a real calendar date) → the IMAP search date 'dd-Mon-yyyy'; else `invalid_input{field}`. */
export function imapDate(ymd: string, field: string): string {
  const m = typeof ymd === 'string' ? /^(\d{4})-(\d{2})-(\d{2})$/.exec(ymd) : null;
  if (m === null) throw invalid(field);
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) throw invalid(field);
  return `${m[3]}-${MONTHS[month - 1]}-${m[1]}`;
}

/** Joins words with single spaces, merging adjacent text. A word may end in a literal. */
function compose(words: readonly (readonly CommandPart[])[]): CommandPart[] {
  const out: CommandPart[] = [];
  const pushText = (s: string): void => {
    const last = out[out.length - 1];
    if (typeof last === 'string') out[out.length - 1] = last + s;
    else out.push(s);
  };
  words.forEach((word, i) => {
    if (i > 0) pushText(' ');
    for (const p of word) {
      if (typeof p === 'string') pushText(p);
      else out.push(p);
    }
  });
  return out;
}

// ----- Session and mailbox commands -----

export function buildCapability(): Command {
  return ['CAPABILITY'];
}

export function buildLogout(): Command {
  return ['LOGOUT'];
}

/** base64("\0" + user + "\0" + password) for SASL PLAIN. Empty values or a NUL → `internal` (never echoed). */
export function plainInitialResponse(user: string, password: string): string {
  if (typeof user !== 'string' || typeof password !== 'string' || user.length === 0 || password.length === 0
    || user.length > 512 || password.length > 1024 || user.includes('\u0000') || password.includes('\u0000')) {
    throw internal();
  }
  const bytes = encoder.encode(`\u0000${user}\u0000${password}`);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/** `AUTHENTICATE PLAIN <ir>` with SASL-IR, else bare `AUTHENTICATE PLAIN` (the response follows the '+'). */
export function buildAuthenticatePlain(initialResponse: string | null): Command {
  if (initialResponse === null) return ['AUTHENTICATE PLAIN'];
  if (typeof initialResponse !== 'string' || !BASE64_RE.test(initialResponse)) throw internal();
  return [`AUTHENTICATE PLAIN ${initialResponse}`];
}

/** `LIST "" "*"`, with `RETURN (SPECIAL-USE)` only when the server advertises SPECIAL-USE. */
export function buildList(specialUse: boolean): Command {
  return [specialUse ? 'LIST "" "*" RETURN (SPECIAL-USE)' : 'LIST "" "*"'];
}

export function buildStatus(name: string): Command {
  return compose([['STATUS'], [mailbox(name)], ['(MESSAGES UNSEEN UIDVALIDITY)']]);
}

/** SELECT (read-write; writes only). */
export function buildSelect(name: string): Command {
  return compose([['SELECT'], [mailbox(name)]]);
}

/** EXAMINE (reads). The server's READ-WRITE answer is ignored: read paths never issue a state-changing command. */
export function buildExamine(name: string): Command {
  return compose([['EXAMINE'], [mailbox(name)]]);
}

// ----- Search -----

export interface SearchCriteria {
  /** 'YYYY-MM-DD' (IMAP date semantics; SINCE is inclusive, BEFORE exclusive). */
  since?: string;
  before?: string;
  from?: string;
  to?: string;
  subject?: string;
  text?: string;
  unseen?: boolean;
  flagged?: boolean;
  /** Cursor: only UIDs below this value (≥ 2), sent as `UID 1:<uidBelow-1>`. */
  uidBelow?: number;
}

const TERM_KEYS = [['from', 'FROM'], ['to', 'TO'], ['subject', 'SUBJECT'], ['text', 'TEXT']] as const;

/**
 * `UID SEARCH [CHARSET UTF-8] <criteria>`; no criteria → `ALL`. Each text term is an astring; a non-ASCII term is a
 * literal and adds `CHARSET UTF-8`. A blank term (after the CR/LF/NUL check) is omitted.
 */
export function buildUidSearch(c: SearchCriteria): Command {
  if (typeof c !== 'object' || c === null) throw internal();
  const words: CommandPart[][] = [];
  let charset = false;
  if (c.uidBelow !== undefined) {
    if (!isUid(c.uidBelow) || c.uidBelow < 2) throw internal();
    words.push([`UID 1:${c.uidBelow - 1}`]);
  }
  if (c.since !== undefined) words.push([`SINCE ${imapDate(c.since, 'since')}`]);
  if (c.before !== undefined) words.push([`BEFORE ${imapDate(c.before, 'before')}`]);
  for (const [key, keyword] of TERM_KEYS) {
    const v = c[key];
    if (v === undefined) continue;
    if (typeof v !== 'string' || v.length > MAX_TERM_CHARS || CR_LF_NUL_RE.test(v)) throw invalid(key);
    if (v.trim().length === 0) continue;
    const part = astring(v, key);
    if (typeof part !== 'string') charset = true;
    words.push([`${keyword} `, part]);
  }
  for (const [key, keyword] of [['unseen', 'UNSEEN'], ['flagged', 'FLAGGED']] as const) {
    const v = c[key];
    if (v === undefined) continue;
    if (typeof v !== 'boolean') throw internal();
    if (v) words.push([keyword]);
  }
  if (words.length === 0) words.push(['ALL']);
  return compose([['UID SEARCH'], ...(charset ? [['CHARSET UTF-8']] : []), ...words]);
}

// ----- Fetch (always BODY.PEEK; never BODYSTRUCTURE) -----

export const SUMMARY_HEADER_FIELDS = 'FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE';

function byteCount(n: unknown): number {
  if (typeof n !== 'number' || !Number.isInteger(n) || n < 1 || n > MAX_PARTIAL_BYTES) throw internal();
  return n;
}

/** The listing fetch; with `snippetBytes`, also `BODY.PEEK[]<0.snippetBytes>`. */
export function buildUidFetchSummaries(uids: readonly number[], snippetBytes?: number): Command {
  const items = ['UID', 'FLAGS', 'RFC822.SIZE', 'INTERNALDATE', `BODY.PEEK[HEADER.FIELDS (${SUMMARY_HEADER_FIELDS})]`];
  if (snippetBytes !== undefined) items.push(`BODY.PEEK[]<0.${byteCount(snippetBytes)}>`);
  return [`UID FETCH ${uidSet(uids)} (${items.join(' ')})`];
}

export function buildUidFetchSize(uid: number): Command {
  return [`UID FETCH ${uidSet([uid])} (UID RFC822.SIZE)`];
}

/** `BODY.PEEK[]`, or the partial form `BODY.PEEK[]<0.partialBytes>`. */
export function buildUidFetchBody(uid: number, partialBytes?: number): Command {
  const item = partialBytes === undefined ? 'BODY.PEEK[]' : `BODY.PEEK[]<0.${byteCount(partialBytes)}>`;
  return [`UID FETCH ${uidSet([uid])} (UID ${item})`];
}

// ----- State-changing commands (callers require a SELECTed mailbox) -----

export type StoreFlag = '\\Seen' | '\\Flagged';
const STORE_FLAGS: ReadonlySet<string> = new Set<StoreFlag>(['\\Seen', '\\Flagged']);

/** `UID STORE <set> +FLAGS.SILENT (…)` / `-FLAGS.SILENT (…)` for \Seen and \Flagged only. */
export function buildUidStoreFlags(uids: readonly number[], op: '+' | '-', flags: readonly StoreFlag[]): Command {
  if (op !== '+' && op !== '-') throw internal();
  if (!Array.isArray(flags) || flags.length === 0) throw internal();
  for (const f of flags) if (!STORE_FLAGS.has(f)) throw internal();
  return [`UID STORE ${uidSet(uids)} ${op}FLAGS.SILENT (${[...new Set(flags)].join(' ')})`];
}

/** Used only by the MOVE fallback, immediately after a successful UID COPY of the same set. */
export function buildUidStoreDeleted(uids: readonly number[]): Command {
  return [`UID STORE ${uidSet(uids)} +FLAGS.SILENT (\\Deleted)`];
}

export function buildUidCopy(uids: readonly number[], dest: string): Command {
  return compose([[`UID COPY ${uidSet(uids)}`], [mailbox(dest)]]);
}

export function buildUidMove(uids: readonly number[], dest: string): Command {
  return compose([[`UID MOVE ${uidSet(uids)}`], [mailbox(dest)]]);
}

/** The only removal command: an explicit UID set (UIDPLUS), never the plain form (SEC-21). */
export function buildUidExpunge(uids: readonly number[]): Command {
  return [`UID EXPUNGE ${uidSet(uids)}`];
}

export type AppendFlag = '\\Seen' | '\\Draft';
const APPEND_FLAGS: ReadonlySet<string> = new Set<AppendFlag>(['\\Seen', '\\Draft']);

/** `APPEND <mbox> (<flags>) {n}` + the message. The message must be non-empty and free of NUL (RFC 3501 CHAR8). */
export function buildAppend(name: string, flags: readonly AppendFlag[], message: Uint8Array): Command {
  if (!Array.isArray(flags)) throw internal();
  for (const f of flags) if (!APPEND_FLAGS.has(f)) throw internal();
  if (!(message instanceof Uint8Array) || message.byteLength === 0 || message.includes(0)) throw internal();
  const words: CommandPart[][] = [['APPEND'], [mailbox(name)]];
  if (flags.length > 0) words.push([`(${[...new Set(flags)].join(' ')})`]);
  words.push([{ literal: message }]);
  return compose(words);
}

// ----- Rendering -----

function concat(chunks: readonly Uint8Array[]): Uint8Array {
  let n = 0;
  for (const c of chunks) n += c.byteLength;
  const out = new Uint8Array(n);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.byteLength;
  }
  return out;
}

/**
 * Renders `<tag> <parts>\r\n`. Each literal is announced as `{n+}` when `nonSync(n)` allows a non-synchronizing
 * literal (LITERAL+/LITERAL-), else as `{n}`, which ends a segment: the caller must wait for a '+' continuation
 * before writing the next segment. Text parts must be printable ASCII (else `internal`).
 */
export function renderCommand(tag: string, parts: Command, nonSync: (n: number) => boolean): Uint8Array[] {
  if (typeof tag !== 'string' || !TAG_RE.test(tag) || !Array.isArray(parts) || parts.length === 0) throw internal();
  const segments: Uint8Array[] = [];
  let chunks: Uint8Array[] = [encoder.encode(`${tag} `)];
  for (const p of parts) {
    if (typeof p === 'string') {
      if (!PRINTABLE_RE.test(p)) throw internal();
      chunks.push(encoder.encode(p));
      continue;
    }
    const lit = (p as { literal?: unknown }).literal;
    if (!(lit instanceof Uint8Array)) throw internal();
    const sync = !nonSync(lit.byteLength);
    chunks.push(encoder.encode(`{${lit.byteLength}${sync ? '' : '+'}}\r\n`));
    if (sync) {
      segments.push(concat(chunks));
      chunks = [];
    }
    chunks.push(lit);
  }
  chunks.push(encoder.encode('\r\n'));
  segments.push(concat(chunks));
  return segments;
}
