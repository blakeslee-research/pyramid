// IMAP local ids and search positions (GATEWAY-CONTRACTS C§1 "LocalId rules", C§6; D4c-mail plan §2.3 "Container
// identity", §2.5, §2.11 A-M8). Pure functions over strings and numbers: no I/O, no state, no exported table or
// regular expression. A CONNECTOR-SAFE protocol module: it value-imports only src/core/crypto (base64url) and
// ./folders (the INBOX rule), so the IMAP connectors may import it by value, and core and category code use the same
// functions, so both sides agree on every byte. It answers plain strings: protocol code may not import the gateway
// contract, not even its types (a source rule), so a connector brands a result with the kit's asLocal.
//
// The forms (fixed now, because the v2 ids the next tool surface emits wrap them: `m2.icloud.<b64url(LocalId)>` and
// `f2.icloud.<b64url(LocalId)>`):
//  - a MESSAGE local id is exactly the payload of the mail tools' message id (src/core/ids.ts): `<b64url(utf8 mailbox)>.<uid
//    validity>.<uid>`, the mailbox spelled exactly as the id spells it. So that id is `m1.` followed by the local id,
//    byte for byte, and these functions accept and refuse exactly what encodeMessageId and decodeMessageId accept and
//    refuse (test/unit/categories/mail/local-id.test.ts drives both with a table and a seeded random generator).
//  - a CONTAINER (mailbox) local id is `b64url(utf8 canonical name)`, where the canonical name is `INBOX` for any spelling
//    of INBOX (RFC 3501: INBOX is case-insensitive) and the name itself otherwise. Two names get the same container local
//    id exactly when `sameFolder` (./folders.ts) says they are the same folder, so category code can compare containers by
//    local id where the old mail service (src/mail/service.ts at commit 20dd784, kept as the test oracle
//    test/oracle/mail-service-head.ts) compared names with sameFolder. A name that is not well-formed UTF-16 (a lone surrogate) has
//    no container local id: UTF-8 cannot carry it, and no folder name the client decodes from LIST is one.
//  - an IMAP search POSITION is the `p1` mail cursor payload without `k` and `q`: `{ f, uv, u }` (folder name, UID
//    validity, the UID the next page stays below), with the cursor decoder's rules (src/core/ids.ts validCursorFields).
//
// Every function answers null for input it does not accept; nothing here throws or echoes a value.
import { b64urlDecode, b64urlEncode } from '../../core/crypto';
import { isInbox } from './folders';

/** A message's parts as decodeMessageId (src/core/ids.ts) returns them. */
export interface ImapMessageRef { readonly mailbox: string; readonly uidValidity: number; readonly uid: number }

/** An IMAP search position: the mail cursor fields (the folder the page was read from, its UIDVALIDITY, the UID the
 *  next page stays below). */
export interface ImapPosition { readonly f: string; readonly uv: number; readonly u: number }

const UINT32_MAX = 4_294_967_295;
/** The payload part of the message-id pattern (ID_PATTERNS.message without its `m1.` prefix). */
const MESSAGE_LOCAL = /^[A-Za-z0-9_-]{1,700}\.[1-9]\d{0,9}\.[1-9]\d{0,9}$/;
/** A container local id: base64url, and a LocalId (at most 1000 characters). */
const MAILBOX_LOCAL = /^[A-Za-z0-9_-]{1,1000}$/;
/** The longest folder name a mail cursor carries (src/core/ids.ts MAX_CURSOR_FOLDER_CHARS). */
const MAX_POSITION_FOLDER_CHARS = 1000;
/** The longest container local id (a LocalId, C§1). */
const MAX_LOCAL_CHARS = 1000;

/** The same decoder settings as src/core/ids.ts: invalid UTF-8 is refused, and a leading BOM is kept as a character. */
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function isUint32Positive(n: unknown): n is number {
  return typeof n === 'number' && Number.isInteger(n) && n >= 1 && n <= UINT32_MAX;
}

/** The UTF-8 text a base64url string encodes, or null (src/core/ids.ts decodeUtf8B64). */
function decodeUtf8B64(s: string): string | null {
  try {
    return utf8.decode(b64urlDecode(s));
  } catch {
    return null;
  }
}

/** True when `s` has no lone surrogate (every high surrogate is followed by a low one, and no low one stands alone). */
function wellFormed(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
  }
  return true;
}

// ---------------------------------------------------------------------------------------------------------------------
// Messages

/**
 * The message local id of `uid` in `mailbox` under `uidValidity`: exactly what follows `m1.` in
 * encodeMessageId(mailbox, uidValidity, uid). Null exactly where encodeMessageId throws (an empty or non-string mailbox,
 * a UID or UIDVALIDITY outside 1..2^32-1, or a mailbox whose base64url form is longer than 700 characters, i.e. more
 * than 525 UTF-8 bytes). Like encodeMessageId it encodes the mailbox as given (a lone surrogate becomes U+FFFD's bytes).
 */
export function packMessageLocal(mailbox: string, uidValidity: number, uid: number): string | null {
  if (typeof mailbox !== 'string' || mailbox.length === 0 || !isUint32Positive(uidValidity) || !isUint32Positive(uid)) return null;
  const local = `${b64urlEncode(mailbox)}.${uidValidity}.${uid}`;
  return MESSAGE_LOCAL.test(local) ? local : null;
}

/** The parts of a message local id, or null: exactly what decodeMessageId returns for `m1.` + `local`, and null
 *  exactly where it refuses (a fresh object each time). */
export function unpackMessageLocal(local: string): ImapMessageRef | null {
  if (typeof local !== 'string' || !MESSAGE_LOCAL.test(local)) return null;
  const parts = local.split('.');
  if (parts.length !== 3) return null;
  const uidValidity = Number(parts[1]);
  const uid = Number(parts[2]);
  if (!isUint32Positive(uidValidity) || !isUint32Positive(uid)) return null;
  const mailbox = decodeUtf8B64(parts[0] ?? '');
  if (mailbox === null || mailbox.length === 0) return null;
  return { mailbox, uidValidity, uid };
}

// ---------------------------------------------------------------------------------------------------------------------
// Containers (mailboxes)

/** `INBOX` for any spelling of INBOX (the rule of src/protocols/imap/folders.ts isInbox), the name itself otherwise. */
export function canonicalMailbox(name: string): string {
  return isInbox(name) ? 'INBOX' : name;
}

/**
 * The container local id of the mailbox `name`: base64url of the UTF-8 of its canonical name. Null for a value that is not
 * a non-empty, well-formed string, or whose local id would be longer than 1000 characters (more than 750 UTF-8 bytes; every
 * name the IMAP client takes from LIST has at most 525, src/protocols/imap/client.ts decodeMailboxName). For well-formed
 * names `a` and `b`: packMailboxLocal(a) === packMailboxLocal(b) exactly when sameFolder(a, b).
 */
export function packMailboxLocal(name: string): string | null {
  if (typeof name !== 'string' || name.length === 0 || !wellFormed(name)) return null;
  const local = b64urlEncode(canonicalMailbox(name));
  return local.length <= MAX_LOCAL_CHARS ? local : null;
}

/** The canonical mailbox name a container local id stands for, or null when `local` is not exactly what
 *  packMailboxLocal produces for some name (malformed base64url, invalid UTF-8, an empty name, or an INBOX spelled other
 *  than `INBOX`). packMailboxLocal(unpackMailboxLocal(x)) === x for every x this accepts. */
export function unpackMailboxLocal(local: string): string | null {
  if (typeof local !== 'string' || !MAILBOX_LOCAL.test(local)) return null;
  const name = decodeUtf8B64(local);
  if (name === null || name.length === 0 || canonicalMailbox(name) !== name || !wellFormed(name)) return null;
  return b64urlEncode(name) === local ? name : null;
}

/** The container local id of the mailbox a message local id names, or null (either step refusing). */
export function mailboxLocalOfMessage(local: string): string | null {
  const m = unpackMessageLocal(local);
  return m === null ? null : packMailboxLocal(m.mailbox);
}

// ---------------------------------------------------------------------------------------------------------------------
// Search positions (A-M8: the mail cursor payload fields)

/** A fresh position `{ f, uv, u }` (in that key order), or null unless `f` is a string of 1..1000 characters without NUL,
 *  CR or LF and `uv` and `u` are integers in 1..2^32-1: the rules decodeCursor applies to a mail cursor. */
export function packImapPosition(f: string, uv: number, u: number): ImapPosition | null {
  if (typeof f !== 'string' || f.length === 0 || f.length > MAX_POSITION_FOLDER_CHARS) return null;
  for (let i = 0; i < f.length; i++) {
    const c = f.charCodeAt(i);
    if (c === 0x00 || c === 0x0a || c === 0x0d) return null;
  }
  if (!isUint32Positive(uv) || !isUint32Positive(u)) return null;
  return { f, uv, u };
}

/** A fresh copy of a position received from core code, or null unless `v` is a plain object (prototype Object.prototype or
 *  null) whose own properties are exactly the data properties `f`, `uv` and `u` with valid values. Reads descriptors only,
 *  so no getter runs. */
export function unpackImapPosition(v: unknown): ImapPosition | null {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return null;
  const proto: unknown = Object.getPrototypeOf(v);
  if (proto !== Object.prototype && proto !== null) return null;
  if (Object.getOwnPropertySymbols(v).length !== 0) return null;
  const names = Object.getOwnPropertyNames(v);
  if (names.length !== 3) return null;
  const read = (k: 'f' | 'uv' | 'u'): unknown => {
    const d = Object.getOwnPropertyDescriptor(v, k);
    return d !== undefined && 'value' in d && d.enumerable === true ? d.value : undefined;
  };
  const f = read('f');
  const uv = read('uv');
  const u = read('u');
  if (typeof f !== 'string' || typeof uv !== 'number' || typeof u !== 'number') return null;
  return packImapPosition(f, uv, u);
}
