// List-Unsubscribe (RFC 2369 section 3.2) and List-Unsubscribe-Post (RFC 8058) for mail_get: parse and validate.
//
// WHY. The owner asks the AI client to unsubscribe them from mailing lists. The addresses for that live in two headers
// that ANY sender writes, so every byte here is attacker-controlled, and the client (or the owner on its advice) may act
// on what this module lets through. The server itself never fetches or sends anything because of these values. This
// module is the only gate between a hostile header and the client, so it is strict, total (it never throws: any
// unexpected input gives `null`), bounded (every scan is capped and linear; there is no regular expression at all) and
// boring. It does no I/O, logs nothing and holds no mutable state.
//
// WHAT IS IMPLEMENTED (RFC 2369 section 3.2): the header value is a list of angle-bracketed URIs separated by commas;
// comments in parentheses and anything outside brackets are ignored; whitespace inside the brackets is ignored (a long
// URI may be folded). Entries are taken in header order. RFC 8058: the List-Unsubscribe-Post header with the single
// key/value pair `List-Unsubscribe=One-Click` announces that a POST to the https URI unsubscribes without a page.
//
// WHAT IS DELIBERATELY REFUSED (each refusal drops the entry silently, or the whole field where stated):
//  - Any header instance count other than exactly one List-Unsubscribe: the field is absent (two are ambiguous; neither
//    is more trustworthy than the other). D6b FIX D-FIX-UNSUB: instances whose values are IDENTICAL (byte for byte)
//    collapse to one, because a sender that repeats the very same header says nothing ambiguous; two instances that
//    differ in any byte still give no field. Look-alike keys (whitespace before the colon, which postal-mime keeps in
//    the key) never match.
//  - Every scheme but `https:` and `mailto:` (`http:` included: RFC 8058 requires https, and plain http is
//    rewritable in transit).
//  - RFC 2047 encoded words are not decoded: URIs are ASCII, and `=?` text fails validation wherever it is not valid
//    URI text.
//  - Any entry with a character outside printable ASCII (0x21-0x7E): Unicode hosts and text, controls, invisible and
//    bidirectional characters. IDN hosts are accepted only as written punycode (`xn--` labels), so a look-alike Unicode
//    host never reaches the client.
//  - https: userinfo, any port but 443, every IP literal (IPv4 in any spelling, bracketed IPv6), single-label hosts,
//    special-use and internal-looking top-level names, malformed or control-encoding percent escapes, and the
//    characters a URL parser rewrites or a reader confuses (backslash, quotes, braces, pipe, caret, backtick).
//  - mailto: several addresses, `to`/`cc`/`bcc` fields (they add recipients), a fragment, a repeated subject or body,
//    and an address that holds `?`, `&`, `#` or `%` once decoded.
//  - In the mailto subject and body, the brackets the server reserves for its own notes (U+27EA/U+27EB) are turned
//    into guillemets, as in message bodies: no value of the field can carry a server note.
//
// The plan for this field is docs/GATEWAY-SECURITY.md (the unsubscribe field) once written; the tests are
// test/unit/core/list-unsubscribe.test.ts.
//
// IMPORTS. Only ./address (the one address normalizer every address path uses). The built-ins used are string methods
// on values this module made, `Array.isArray`, `Object.freeze` and `decodeURIComponent` (inside try), exactly as the
// neighbouring core modules (address.ts, content.ts) use them; neither of those takes the captured intrinsics.
import { normalizeAddress } from './address';

/** The validated unsubscribe options of one message. Every string is plain (not UntrustedText): a cut URL could point elsewhere. */
export interface MailUnsubscribe {
  /** 0-2 https URIs, header order, host lowercased, path and query exactly as written. */
  https: string[];
  /** 0-2 mailto targets, header order: one address (lowercased, as every recipient path writes it), and the decoded, sanitized, capped subject and body. */
  mailto: { address: string; subject: string | null; body: string | null }[];
  /** True only for exactly one `List-Unsubscribe-Post: List-Unsubscribe=One-Click` AND at least one https entry. */
  oneClick: boolean;
}

/** Bounds (frozen). Real lists use one or two entries of a few hundred characters; anything beyond these is hostile. */
export const LIST_UNSUBSCRIBE_LIMITS = Object.freeze({
  /** A List-Unsubscribe value longer than this gives no field at all (nothing of it is scanned). */
  valueMaxChars: 8_192,
  /** More bracketed entries than this (valid or not) gives no field at all. */
  entriesMax: 16,
  /** At most this many https entries are kept (the first ones, header order). */
  httpsKept: 2,
  /** At most this many mailto entries are kept (the first ones, header order). */
  mailtoKept: 2,
  /** Longest entry (inside the brackets, whitespace removed) that is considered; a longer one is dropped, never cut. */
  entryMaxChars: 2_048,
  /** The decoded mailto subject and body are each capped at this many UTF-16 code units (no surrogate pair split). */
  mailtoTextMax: 200,
  /** Deepest comment nesting skipped; deeper gives no field at all. */
  commentDepthMax: 8,
  /** A header list longer than this gives no field at all (only keys are compared, but the walk is still bounded). */
  headersMax: 10_000,
} as const);

/** The one value of List-Unsubscribe-Post that sets `oneClick` (RFC 8058 section 3.1); compared exactly, case-sensitive. */
export const ONE_CLICK_VALUE = 'List-Unsubscribe=One-Click';

type MailtoEntry = MailUnsubscribe['mailto'][number];

/**
 * Top-level names that never denote a public internet host: RFC 6761 `localhost`, RFC 6762 `local`, RFC 7686 `onion`,
 * the infrastructure `arpa` (reverse lookups, RFC 8375 `home.arpa`), ICANN's reserved `internal`, and the never
 * delegated names private networks use (`localdomain`, `intranet`, `lan`, `home`, `corp`, `private`). A link to one
 * would make the owner's browser reach into their own network. Kept private and frozen; compared lowercase.
 */
const SPECIAL_USE_TLDS: readonly string[] = Object.freeze([
  'localhost', 'local', 'localdomain', 'internal', 'intranet', 'lan', 'home', 'corp', 'private', 'arpa', 'onion',
]);

/**
 * Invisible code points removed from the decoded mailto subject and body: the same inclusive ranges as
 * INVISIBLE_CODE_POINT_RANGES in ./content (a unit test ties the two). Restated rather than imported so this module
 * keeps its single import.
 */
const INVISIBLE_RANGES: readonly (readonly [number, number])[] = Object.freeze([
  [0x00ad, 0x00ad], [0x034f, 0x034f], [0x061c, 0x061c], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180b, 0x180f],
  [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x206f], [0x3164, 0x3164], [0xfe00, 0xfe0f], [0xfeff, 0xfeff],
  [0xffa0, 0xffa0], [0xfff0, 0xfffb], [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a], [0xe0000, 0xe0fff],
] as const);

// ---------------------------------------------------------------------------------------------
// Character tests (code units; no regular expressions anywhere in this module)

function isAlpha(c: number): boolean {
  return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
}

function isDigit(c: number): boolean {
  return c >= 0x30 && c <= 0x39;
}

function isHex(c: number): boolean {
  return isDigit(c) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);
}

function hexValue(c: number): number {
  if (isDigit(c)) return c - 0x30;
  if (c >= 0x41 && c <= 0x46) return c - 0x37;
  return c - 0x57;
}

/** Letters, digits, hyphen: the LDH host label alphabet. */
function isLdh(c: number): boolean {
  return isAlpha(c) || isDigit(c) || c === 0x2d;
}

/** Every code unit is printable ASCII 0x21-0x7E (no space, no control, nothing beyond ASCII). Empty is false. */
function isPrintableAscii(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return false;
  }
  return true;
}

/** ASCII lowercase of a short prefix, for scheme comparison (case-insensitive by RFC 3986). */
function lowerAscii(s: string): string {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    out += c >= 0x41 && c <= 0x5a ? String.fromCharCode(c + 0x20) : s.charAt(i);
  }
  return out;
}

function isInvisible(cp: number): boolean {
  for (const [lo, hi] of INVISIBLE_RANGES) if (cp >= lo && cp <= hi) return true;
  return false;
}

/** decodeURIComponent, with any throw (malformed escape, invalid UTF-8) as null. */
function percentDecode(s: string): string | null {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------------------------
// Hosts

/**
 * A registrable-looking DNS name: LDH labels of 1-63 characters joined by single dots, at least two labels, at most 253
 * characters in all, no label starting or ending with `-`, and a last label that starts with a letter and is not a
 * special-use name. The last-label rule refuses every IPv4 spelling a URL parser accepts (dotted, decimal, octal and
 * `0x` hex numbers all end in a label starting with a digit); `[`, `:` and `@` are not in the alphabet, so IPv6
 * literals and userinfo cannot appear; an empty label refuses a leading or trailing dot and `a..b`.
 */
function validHost(host: string): boolean {
  const n = host.length;
  if (n < 1 || n > 253) return false;
  let labelStart = 0;
  let lastStart = 0;
  let labels = 0;
  for (let i = 0; i <= n; i++) {
    if (i === n || host.charCodeAt(i) === 0x2e) {
      const len = i - labelStart;
      if (len < 1 || len > 63) return false;
      if (host.charCodeAt(labelStart) === 0x2d || host.charCodeAt(i - 1) === 0x2d) return false;
      labels += 1;
      lastStart = labelStart;
      labelStart = i + 1;
    } else if (!isLdh(host.charCodeAt(i))) {
      return false;
    }
  }
  if (labels < 2) return false;
  if (!isAlpha(host.charCodeAt(lastStart))) return false;
  return !SPECIAL_USE_TLDS.includes(lowerAscii(host.slice(lastStart)));
}

// ---------------------------------------------------------------------------------------------
// The header value

/**
 * One left-to-right scan of a List-Unsubscribe value into its bracketed entries, header order, with SP and HTAB removed
 * from inside each (RFC 2369: whitespace inside the brackets is ignored; postal-mime keeps folding whitespace).
 *  - `(` skips a comment (nesting up to commentDepthMax, deeper gives null; `\` quotes the next character). An
 *    unterminated comment ends the scan.
 *  - `<` takes the text up to the next `>` (indexOf). No `>` ends the scan. An entry holding another `<` is dropped.
 *  - Anything else (commas, whitespace, unbracketed text) is skipped.
 *  - More than entriesMax bracketed entries (counted whether kept or dropped) gives null; so does a value over
 *    valueMaxChars or a non-string.
 * Entries are returned unvalidated (possibly empty). Every character is visited a bounded number of times: linear.
 */
export function listUnsubscribeEntries(value: string): string[] | null {
  if (typeof value !== 'string' || value.length > LIST_UNSUBSCRIBE_LIMITS.valueMaxChars) return null;
  const n = value.length;
  const out: string[] = [];
  let bracketed = 0;
  let i = 0;
  while (i < n) {
    const c = value.charCodeAt(i);
    if (c === 0x28) {
      // Comment.
      let depth = 0;
      let j = i;
      let closed = false;
      while (j < n) {
        const d = value.charCodeAt(j);
        if (d === 0x5c) {
          j += 2;
          continue;
        }
        if (d === 0x28) {
          depth += 1;
          if (depth > LIST_UNSUBSCRIBE_LIMITS.commentDepthMax) return null;
        } else if (d === 0x29) {
          depth -= 1;
          if (depth === 0) {
            closed = true;
            j += 1;
            break;
          }
        }
        j += 1;
      }
      if (!closed) break;
      i = j;
    } else if (c === 0x3c) {
      const close = value.indexOf('>', i + 1);
      if (close < 0) break;
      bracketed += 1;
      if (bracketed > LIST_UNSUBSCRIBE_LIMITS.entriesMax) return null;
      const inner = value.slice(i + 1, close);
      if (inner.indexOf('<') < 0) out.push(removeWsp(inner));
      i = close + 1;
    } else {
      i += 1;
    }
  }
  return out;
}

/** Removes every SP and HTAB (nothing else). */
function removeWsp(s: string): string {
  if (s.indexOf(' ') < 0 && s.indexOf('\t') < 0) return s;
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c !== 0x20 && c !== 0x09) out += s.charAt(i);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// https

/**
 * Characters refused anywhere after the host: ones a URL parser rewrites (`\` is read as `/`) or that only appear in
 * forged or confusing text (`<`, `>`, `"`, `{`, `}`, `|`, `^`, backtick).
 */
function isRefusedUriChar(c: number): boolean {
  return c === 0x5c || c === 0x3c || c === 0x3e || c === 0x22 || c === 0x7b || c === 0x7d || c === 0x7c || c === 0x5e || c === 0x60;
}

/**
 * Path, query and fragment as written: printable ASCII already; no refused character; every `%` followed by two hex
 * digits that do not encode a control (0x00-0x1F, 0x7F: an encoded NUL or CRLF has no business in an unsubscribe URI).
 */
function validRest(rest: string): boolean {
  const n = rest.length;
  for (let i = 0; i < n; i++) {
    const c = rest.charCodeAt(i);
    if (isRefusedUriChar(c)) return false;
    if (c === 0x25) {
      if (i + 2 >= n) return false;
      const h = rest.charCodeAt(i + 1);
      const l = rest.charCodeAt(i + 2);
      if (!isHex(h) || !isHex(l)) return false;
      const byte = hexValue(h) * 16 + hexValue(l);
      if (byte < 0x20 || byte === 0x7f) return false;
      i += 2;
    }
  }
  return true;
}

/**
 * One https entry, or null. Accepted: `https://HOST[:443][/|?|#REST]`, scheme case-insensitive, HOST per validHost,
 * REST per validRest, 1-entryMaxChars printable ASCII characters in all. Output: `https://` + lowercase host + REST
 * exactly as written (`:443` removed; percent-encoding never normalized, since that could change a signed token).
 */
export function validHttpsUnsubscribe(entry: string): string | null {
  if (typeof entry !== 'string' || entry.length > LIST_UNSUBSCRIBE_LIMITS.entryMaxChars || !isPrintableAscii(entry)) return null;
  if (lowerAscii(entry.slice(0, 8)) !== 'https://') return null;
  const n = entry.length;
  let i = 8;
  while (i < n) {
    const c = entry.charCodeAt(i);
    if (!isLdh(c) && c !== 0x2e) break;
    i += 1;
  }
  const host = entry.slice(8, i);
  if (!validHost(host)) return null;
  let rest = entry.slice(i);
  if (rest.charCodeAt(0) === 0x3a) {
    // A port: only exactly `:443`, and it is dropped.
    if (rest.slice(0, 4) !== ':443') return null;
    rest = rest.slice(4);
  }
  if (rest.length > 0) {
    const c = rest.charCodeAt(0);
    // The host must end at `/`, `?`, `#` or the end: `@` (userinfo), `_`, `\`, a second `:` and the rest all fail here.
    if (c !== 0x2f && c !== 0x3f && c !== 0x23) return null;
    if (!validRest(rest)) return null;
  }
  return `https://${lowerAscii(host)}${rest}`;
}

// ---------------------------------------------------------------------------------------------
// mailto

/** U+00AB and U+00BB (guillemets): what the server's reserved note brackets U+27EA/U+27EB become in sender text. */
const NOTE_OPEN_NEUTRAL = String.fromCharCode(0xab);
const NOTE_CLOSE_NEUTRAL = String.fromCharCode(0xbb);

/**
 * Decoded subject or body text: C0 and C1 controls, SP and U+2028/U+2029 become one space between words (runs collapse;
 * none at either end); invisible code points are removed; the envelope brackets U+27E6/U+27E7 and their look-alikes
 * U+301A/U+301B become `[`/`]` (as content.ts sanitizeText does, so sanitizeText leaves the result unchanged); the
 * brackets the server reserves for its own notes, U+27EA/U+27EB, become the guillemets U+00AB/U+00BB, one for one, as
 * in message bodies (a sender cannot write a server note into the field); lone surrogates are removed. Capped at
 * mailtoTextMax code units, whole code points only. Empty gives null.
 */
function cleanMailtoText(s: string): string | null {
  const max = LIST_UNSUBSCRIBE_LIMITS.mailtoTextMax;
  let out = '';
  let space = false;
  const n = s.length;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    let cp = c;
    let unit = s.charAt(i);
    if (c >= 0xd800 && c <= 0xdfff) {
      const d = i + 1 < n ? s.charCodeAt(i + 1) : 0;
      if (c > 0xdbff || d < 0xdc00 || d > 0xdfff) continue; // lone surrogate
      cp = (c - 0xd800) * 0x400 + (d - 0xdc00) + 0x10000;
      unit = s.slice(i, i + 2);
      i += 1;
    }
    if (cp <= 0x20 || (cp >= 0x7f && cp <= 0x9f) || cp === 0x2028 || cp === 0x2029) {
      space = out.length > 0;
      continue;
    }
    if (isInvisible(cp)) continue;
    if (cp === 0x27e6 || cp === 0x301a) unit = '[';
    else if (cp === 0x27e7 || cp === 0x301b) unit = ']';
    else if (cp === 0x27ea) unit = NOTE_OPEN_NEUTRAL;
    else if (cp === 0x27eb) unit = NOTE_CLOSE_NEUTRAL;
    const add = space ? ` ${unit}` : unit;
    if (out.length + add.length > max) break;
    out += add;
    space = false;
  }
  return out.length > 0 ? out : null;
}

/** A decoded mailto address holding `,` (a second address), `?` or `&` (fields), `#` (a fragment) or `%` (an escape). */
function hasRefusedAddressChar(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x2c || c === 0x3f || c === 0x26 || c === 0x23 || c === 0x25) return true;
  }
  return false;
}

/**
 * One mailto entry, or null. Accepted: `mailto:ADDR[?HFIELDS]`, scheme case-insensitive, no fragment, 1-entryMaxChars
 * printable ASCII characters in all.
 *  - ADDR (1-254 characters as written) is percent-decoded and must be exactly one address: printable ASCII, none of
 *    `,` `?` `&` `#` `%` (each would add a recipient or a field, or decode again, if anyone rebuilt a mailto URI from
 *    the value), accepted by normalizeAddress unchanged apart from case (so no trimming and no inner `mailto:`
 *    prefix), and its domain must pass the https host rules (last label starts with a letter, not a special-use
 *    name). Output: that normalized address, LOWERCASED whole, the form every recipient path gives an address
 *    (normEmail in src/mcp/schemas.ts, through normalizeAddress), so the address the field shows is the address a
 *    draft to it holds. The local part's letter case is not preserved, although a list may read it as a case-sensitive
 *    token, because no outbound path preserves it; preserving it end to end is left to a later step.
 *  - HFIELDS split on `&`; each name is percent-decoded (so `%74o` is `to`) and compared case-insensitively. A `to`,
 *    `cc` or `bcc` field drops the entry (they add recipients); a second `subject` or `body` drops it; other names
 *    are ignored. Subject and body are percent-decoded as UTF-8 (`+` stays `+`, RFC 6068) and cleaned (cleanMailtoText).
 *  - Any malformed escape drops the entry.
 */
export function validMailtoUnsubscribe(entry: string): MailtoEntry | null {
  if (typeof entry !== 'string' || entry.length > LIST_UNSUBSCRIBE_LIMITS.entryMaxChars || !isPrintableAscii(entry)) return null;
  if (lowerAscii(entry.slice(0, 7)) !== 'mailto:') return null;
  const rest = entry.slice(7);
  if (rest.indexOf('#') >= 0) return null;
  const q = rest.indexOf('?');
  const rawAddress = q < 0 ? rest : rest.slice(0, q);
  if (rawAddress.length < 1 || rawAddress.length > 254) return null;
  const decoded = percentDecode(rawAddress);
  if (decoded === null || !isPrintableAscii(decoded) || hasRefusedAddressChar(decoded)) return null;
  const address = normalizeAddress(decoded);
  if (address === null || address !== lowerAscii(decoded)) return null;
  if (!validHost(address.slice(address.lastIndexOf('@') + 1))) return null;
  let subject: string | null = null;
  let body: string | null = null;
  let sawSubject = false;
  let sawBody = false;
  if (q >= 0) {
    for (const field of rest.slice(q + 1).split('&')) {
      if (field.length === 0) continue;
      const eq = field.indexOf('=');
      const name = percentDecode(eq < 0 ? field : field.slice(0, eq));
      const value = percentDecode(eq < 0 ? '' : field.slice(eq + 1));
      if (name === null || value === null) return null;
      const key = lowerAscii(name);
      if (key === 'to' || key === 'cc' || key === 'bcc') return null;
      if (key === 'subject') {
        if (sawSubject) return null;
        sawSubject = true;
        subject = cleanMailtoText(value);
      } else if (key === 'body') {
        if (sawBody) return null;
        sawBody = true;
        body = cleanMailtoText(value);
      }
    }
  }
  return Object.freeze({ address, subject, body });
}

// ---------------------------------------------------------------------------------------------
// Assembly

/** WSP (SP, HTAB) trim; postal-mime already trims, but the exported function may be given other lists. */
function trimWsp(s: string): string {
  let a = 0;
  let b = s.length;
  while (a < b && (s.charCodeAt(a) === 0x20 || s.charCodeAt(a) === 0x09)) a += 1;
  while (b > a && (s.charCodeAt(b - 1) === 0x20 || s.charCodeAt(b - 1) === 0x09)) b -= 1;
  return s.slice(a, b);
}

/**
 * The unsubscribe field of one message from its ROOT header list as postal-mime delivers it (`email.headers`: every
 * instance in document order, `key` lowercased with any whitespace before the colon kept, `value` unfolded,
 * WSP-trimmed, not RFC 2047-decoded). Returns a frozen MailUnsubscribe, or null when the field must be absent:
 * not exactly one `list-unsubscribe` header (instances with identical values count as one, D-FIX-UNSUB), a value that fails listUnsubscribeEntries, or no https and no mailto
 * entry surviving validation. Identical outputs collapse (a mailto address compared case-insensitively); the first httpsKept https and mailtoKept mailto entries are
 * kept in header order. `oneClick` per ONE_CLICK_VALUE (exactly one `list-unsubscribe-post` header whose WSP-trimmed
 * value equals it, case-sensitive) and at least one kept https entry. Never throws.
 */
export function unsubscribeFromHeaders(headers: readonly { readonly key: string; readonly value: string }[]): MailUnsubscribe | null {
  try {
    return fromHeaders(headers);
  } catch {
    return null;
  }
}

function fromHeaders(headers: unknown): MailUnsubscribe | null {
  if (!Array.isArray(headers)) return null;
  const count = headers.length;
  if (typeof count !== 'number' || count > LIST_UNSUBSCRIBE_LIMITS.headersMax) return null;
  let listValue: unknown = undefined;
  let listCount = 0;
  let postValue: unknown = undefined;
  let postCount = 0;
  for (let i = 0; i < count; i++) {
    const h: unknown = headers[i];
    if (h === null || typeof h !== 'object') continue;
    const key: unknown = (h as { key?: unknown }).key;
    if (key === 'list-unsubscribe') {
      const value: unknown = (h as { value?: unknown }).value;
      // D-FIX-UNSUB: a repeat of the identical string is the same header once; any other second instance is ambiguous.
      if (listCount >= 1 && !(typeof value === 'string' && value === listValue)) return null;
      listCount = 1;
      listValue = value;
    } else if (key === 'list-unsubscribe-post') {
      postCount += 1;
      postValue = (h as { value?: unknown }).value;
    }
  }
  if (listCount !== 1 || typeof listValue !== 'string') return null;
  const entries = listUnsubscribeEntries(listValue);
  if (entries === null) return null;

  const https: string[] = [];
  const mailto: MailtoEntry[] = [];
  for (const entry of entries) {
    const scheme = lowerAscii(entry.slice(0, 7));
    if (scheme === 'https:/') {
      if (https.length >= LIST_UNSUBSCRIBE_LIMITS.httpsKept) continue;
      const url = validHttpsUnsubscribe(entry);
      if (url !== null && !https.includes(url)) https.push(url);
    } else if (scheme === 'mailto:') {
      if (mailto.length >= LIST_UNSUBSCRIBE_LIMITS.mailtoKept) continue;
      const m = validMailtoUnsubscribe(entry);
      if (m !== null) {
        // Duplicates compare the address case-insensitively (addresses that differ only in letter case are one address; the address is returned lowercased, as every recipient path writes it), subject and body exactly.
        const key = lowerAscii(m.address);
        if (!mailto.some((x) => lowerAscii(x.address) === key && x.subject === m.subject && x.body === m.body)) mailto.push(m);
      }
    }
    // Every other scheme (http included) is dropped silently.
  }
  if (https.length === 0 && mailto.length === 0) return null;

  const oneClick = postCount === 1 && typeof postValue === 'string' && trimWsp(postValue) === ONE_CLICK_VALUE && https.length > 0;
  return Object.freeze({
    https: Object.freeze(https) as string[],
    mailto: Object.freeze(mailto) as MailtoEntry[],
    oneClick,
  });
}
