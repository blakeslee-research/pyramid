// MIME header utilities (DESIGN s.9.3, SEC-19, SEC-44): header-value hygiene, RFC 2047 encoding, folding,
// Message-ID validation, RFC 5322 dates, bare address lists and display-name hygiene.
// Every header the bridge writes goes through `formatHeader`, which sanitizes the value whatever its source.
import { normalizeAddress } from '../../core/address';
import { BridgeError } from '../../core/errors';

/** Maximum header value length (chars) before encoding (s.9.3). */
export const HEADER_VALUE_MAX = 998;

/** Fold target for header lines (RFC 5322 recommends <= 78 chars; the hard limit is 998). */
const FOLD_AT = 78;

/** RFC 2047 encoded words are at most 75 chars: `=?UTF-8?B?` (10) + base64 + `?=` (2) -> 60 base64 chars = 45 bytes. */
const ENCODED_WORD_MAX_BYTES = 45;

/** The only header names the bridge ever writes (s.9.3); callers can never add another. */
export const HEADER_NAMES = Object.freeze([
  'From', 'To', 'Cc', 'Bcc', 'Subject', 'Date', 'Message-ID', 'In-Reply-To', 'References', 'MIME-Version',
  'Content-Type', 'Content-Transfer-Encoding', 'X-Generated-By',
] as const);
export type HeaderName = (typeof HEADER_NAMES)[number];
const HEADER_NAME_SET: ReadonlySet<string> = new Set(HEADER_NAMES);

/**
 * Message-ID syntax (s.9.3): no `<`, `>`, whitespace or controls inside the brackets. Private on purpose: an exported
 * regular expression object is mutable shared state (`compile` replaces its matcher even when frozen), so the module
 * exports only the predicate below.
 */
const MESSAGE_ID_RE = /^<[!-;=?-~]{1,250}@[!-;=?-~]{1,250}>$/;

/** True when `v` has the Message-ID syntax of s.9.3 (no trimming): the verdict of the pattern, for every input. */
export function isMessageId(v: string): boolean {
  return MESSAGE_ID_RE.test(v);
}

/** At most this many References are kept (s.9.3). */
export const MAX_REFERENCES = 20;

// C0, DEL, C1, plus the Unicode line/paragraph separators (some clients treat them as line breaks).
const HEADER_CONTROLS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;

/** Every C0/C1 control (including CR, LF, NUL and TAB) -> space; collapse runs of spaces; trim. No length cap. */
function cleanHeaderValue(s: string): string {
  return s.replace(HEADER_CONTROLS_RE, ' ').replace(/ {2,}/g, ' ').trim();
}

/**
 * Header-value hygiene (s.9.3): `cleanHeaderValue`, then a cap at 998 chars (never splitting a surrogate pair). Applied
 * to every free-text header value from any source. Never to a list of addresses or Message-IDs: a cut there drops
 * entries and can leave a different, valid address at the end.
 */
export function sanitizeHeaderValue(s: unknown): string {
  if (typeof s !== 'string') return '';
  let v = cleanHeaderValue(s);
  if (v.length > HEADER_VALUE_MAX) {
    let end = HEADER_VALUE_MAX;
    const c = v.charCodeAt(end - 1);
    if (c >= 0xd800 && c <= 0xdbff) end -= 1;
    v = v.slice(0, end).trimEnd();
  }
  return v;
}

/** The Message-ID if it matches s.9.3 after trimming surrounding whitespace, else null (dropped). */
export function validMessageId(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = v.trim();
  return MESSAGE_ID_RE.test(t) ? t : null;
}

/** Most characters of a References-style value that are looked at, counted from its end (the newest ids are last). */
const MESSAGE_ID_LIST_MAX = 65_536;

/** The whitespace-separated tokens of a References-style value; past MESSAGE_ID_LIST_MAX only whole tokens of its end. */
function idTokens(v: string): string[] {
  if (v.length <= MESSAGE_ID_LIST_MAX) return cleanHeaderValue(v).split(' ');
  // The first token of the slice may be the end of a longer one: dropped.
  return cleanHeaderValue(`x${v.slice(-MESSAGE_ID_LIST_MAX)}`).split(' ').slice(1);
}

/**
 * Splits a References/In-Reply-To style value into Message-IDs. Controls become spaces, then the value is split on
 * whitespace; every token not matching s.9.3 is dropped. An id is never cut. Duplicates are removed keeping the last
 * occurrence; the result keeps at most `max` ids (the last ones).
 */
export function validMessageIdList(v: unknown, max: number = MAX_REFERENCES): string[] {
  let tokens: string[];
  if (Array.isArray(v)) tokens = v.flatMap((x) => (typeof x === 'string' ? idTokens(x) : []));
  else if (typeof v === 'string') tokens = idTokens(v);
  else return [];
  const valid = tokens.filter((t) => MESSAGE_ID_RE.test(t));
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = valid.length - 1; i >= 0; i--) {
    const id = valid[i]!;
    if (seen.has(id)) continue;
    seen.add(id);
    out.push(id);
  }
  out.reverse();
  return out.slice(Math.max(0, out.length - Math.max(0, Math.floor(max))));
}

/** A new Message-ID `<uuid@domain>`; the domain must be a valid address domain. */
export function newMessageId(domain: string, uuid: string = crypto.randomUUID()): string {
  const id = `<${uuid}@${domain}>`;
  if (normalizeAddress(`x@${domain}`) === null || !MESSAGE_ID_RE.test(id)) throw new BridgeError('internal');
  return id;
}

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'] as const;
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'] as const;
const pad2 = (n: number): string => String(n).padStart(2, '0');

/** RFC 5322 date in UTC, e.g. `Wed, 11 Nov 2026 10:00:00 +0000`. */
export function formatDate(ms: number): string {
  const d = new Date(ms);
  if (!Number.isFinite(ms) || Number.isNaN(d.getTime())) throw new BridgeError('internal');
  return `${DAYS[d.getUTCDay()]}, ${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()} `
    + `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())} +0000`;
}

/**
 * Bare, normalized addresses: each entry through `normalizeAddress`; invalid entries are dropped; duplicates removed.
 * Display names never survive (there is no display-name formatter, s.6.9).
 */
export function bareAddresses(list: readonly unknown[] | null | undefined): string[] {
  if (!Array.isArray(list)) return [];
  const out: string[] = [];
  for (const a of list) {
    if (typeof a !== 'string') continue;
    const n = normalizeAddress(a);
    if (n !== null && !out.includes(n)) out.push(n);
  }
  return out;
}

const AT_SIGNS_RE = /[@\uff20\ufe6b]/;   // @, fullwidth at sign, small at sign

/**
 * Display name for a parsed address (read paths only; nothing the bridge writes carries a display name).
 * Sanitized as a header value, capped at 200 chars; empty -> null; a name containing an at-sign (it could pose as an
 * address, e.g. `"friend@example.org" <evil@x>`) -> null.
 */
export function safeDisplayName(name: unknown): string | null {
  const v = sanitizeHeaderValue(name);
  if (v.length === 0 || AT_SIGNS_RE.test(v)) return null;
  if (v.length <= 200) return v;
  let end = 200;
  const c = v.charCodeAt(end - 1);
  if (c >= 0xd800 && c <= 0xdbff) end -= 1;
  return v.slice(0, end);
}

const encoder = new TextEncoder();

function b64(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

/**
 * RFC 2047 `=?UTF-8?B?...?=` words for `s`, each <= 75 chars, splitting only between code points
 * (never inside a UTF-8 sequence).
 */
export function encodeWords(s: string): string[] {
  const words: string[] = [];
  let chunk: number[] = [];
  for (const cp of s) {
    const bytes = encoder.encode(cp);
    if (chunk.length + bytes.length > ENCODED_WORD_MAX_BYTES && chunk.length > 0) {
      words.push(`=?UTF-8?B?${b64(Uint8Array.from(chunk))}?=`);
      chunk = [];
    }
    for (const b of bytes) chunk.push(b);
  }
  if (chunk.length > 0) words.push(`=?UTF-8?B?${b64(Uint8Array.from(chunk))}?=`);
  return words;
}

/**
 * Whether an unstructured value must be RFC 2047-encoded: any non-ASCII or non-printable char, a literal `=?`
 * (which a reader could otherwise decode as an encoded word), or a word too long to fold.
 */
export function needsEncoding(v: string): boolean {
  if (/[^\x20-\x7e]/.test(v) || v.includes('=?')) return true;
  return v.split(' ').some((w) => w.length > FOLD_AT - 2);
}

/** Folds space-separated tokens into lines of <= 78 chars where possible; continuation lines start with a space. */
function fold(prefix: string, tokens: readonly string[]): string {
  const lines: string[] = [];
  let line = prefix;
  let first = true;
  for (const tok of tokens) {
    if (tok.length === 0) continue;
    if (first) {
      line += tok;
      first = false;
    } else if (line.length + 1 + tok.length <= FOLD_AT) {
      line += ` ${tok}`;
    } else {
      lines.push(line);
      line = ` ${tok}`;
    }
  }
  lines.push(line);
  return `${lines.join('\r\n')}\r\n`;
}

/**
 * One complete header field, CRLF-terminated. The name must be one of `HEADER_NAMES`.
 * - `text` (unstructured, e.g. Subject): sanitized; RFC 2047-encoded when `needsEncoding`; folded.
 * - `structured` (addresses, Message-IDs, Date, MIME fields): controls removed but NEVER cut (a cut list loses recipients
 *   or ends in another address); must be printable ASCII (else `internal`); folded at spaces.
 * Every produced line is <= 998 octets (asserted).
 */
export function formatHeader(name: HeaderName, value: string, kind: 'text' | 'structured'): string {
  if (!HEADER_NAME_SET.has(name)) throw new BridgeError('internal');
  const v = kind === 'text' ? sanitizeHeaderValue(value) : cleanHeaderValue(value);
  const prefix = `${name}: `;
  let out: string;
  if (kind === 'text') {
    out = needsEncoding(v) ? fold(prefix, encodeWords(v)) : fold(prefix, v.split(' '));
  } else {
    if (/[^\x20-\x7e]/.test(v)) throw new BridgeError('internal');
    out = fold(prefix, v.split(' '));
  }
  for (const line of out.split('\r\n')) {
    if (line.length > 998) throw new BridgeError('internal');
  }
  return out;
}

/** `formatHeader` for an address list: bare normalized addresses joined by `, `. Invalid entries -> `internal`. */
export function formatAddressHeader(name: 'From' | 'To' | 'Cc' | 'Bcc', addresses: readonly string[]): string {
  const bare = addresses.map((a) => normalizeAddress(a));
  if (bare.length === 0 || bare.some((a) => a === null)) throw new BridgeError('internal');
  const out = formatHeader(name, bare.join(', '), 'structured');
  // The field must name exactly these addresses: REST providers take the recipients from it (src/gateway/rest-send.ts).
  if (out.slice(name.length + 1).replace(/[\r\n ]/g, '') !== bare.join(',')) throw new BridgeError('internal');
  return out;
}
