// Opaque ids and cursors (DESIGN §6.2). Every decode re-validates every field.
import { b64urlDecode, b64urlEncode, sha256Hex } from './crypto';
import { BridgeError } from './errors';
import { freeze, isArray, hasOwnProperty, isInteger, jsonParse, jsonStringify, keys as objectKeys, regExpTest, utf8Decode } from './intrinsics';

export type MessageId = string;    // 'm1.' + b64url(utf8 mailbox) + '.' + uidValidity + '.' + uid
export type CalendarId = string;   // 'k1.' + b64url(collection path exactly as in the server's href)
export type EventId = string;      // 'e1.' + b64url(resource path as received)
export type ContactId = string;    // 'c1.' + b64url(resource path as received)
export type RecurrenceId = string; // ORIGINAL instance start: timed 'YYYY-MM-DDTHH:MM:SSZ' (UTC); all-day 'YYYY-MM-DD'

// Google and Microsoft mail accounts (DESIGN §14; Run 2 S2: any number of each, declared on the owner panel):
export type M365MessageId = string;   // 'mo1.' + b64url(utf8 Microsoft Graph immutable message id)
export type GmailMessageId = string;  // 'mg1.' + Gmail message id (lowercase hex)
/**
 * The KIND of a mail account: which first-format message id family its mail binding uses (`m1.` iCloud IMAP, `mo1.`
 * Microsoft Graph, `mg1.` Gmail). It is the binding's provider kind, never read from the account's name: since Run 2 S2
 * a panel account has any id (`work`, `school-2`, …), and its kind is that of its app's provider.
 */
export type MailAccountKind = 'icloud' | 'm365' | 'gmail';
/** The kinds, in a fixed order. */
export const MAIL_ACCOUNT_KINDS: readonly MailAccountKind[] = freeze(['icloud', 'm365', 'gmail'] as MailAccountKind[]);
/** Which mail account KIND a message id belongs to (kept under its old name: before S2 the three kinds were the three accounts). */
export type MailAccount = MailAccountKind;

export const ID_PATTERNS: {
  message: RegExp; m365Message: RegExp; gmailMessage: RegExp; anyMessage: RegExp;
  calendar: RegExp; event: RegExp; contact: RegExp; cursor: RegExp;
} = {
  message: /^m1\.[A-Za-z0-9_-]{1,700}\.[1-9]\d{0,9}\.[1-9]\d{0,9}$/,
  m365Message: /^mo1\.[A-Za-z0-9_-]{8,700}$/,
  gmailMessage: /^mg1\.[0-9a-f]{6,32}$/,
  anyMessage: /^(?:m1\.[A-Za-z0-9_-]{1,700}\.[1-9]\d{0,9}\.[1-9]\d{0,9}|mo1\.[A-Za-z0-9_-]{8,700}|mg1\.[0-9a-f]{6,32})$/,
  calendar: /^k1\.[A-Za-z0-9_-]{4,1400}$/,
  event: /^e1\.[A-Za-z0-9_-]{4,1400}$/,
  contact: /^c1\.[A-Za-z0-9_-]{4,1400}$/,
  // 8192 covers the worst case of a 1000-UTF-16-unit mail folder name (6 JSON bytes per unit) plus the other fields.
  cursor: /^p1\.[A-Za-z0-9_-]{4,8192}$/,
};

const UINT32_MAX = 4_294_967_295;

function isUint32Positive(n: number): boolean {
  return isInteger(n) && n >= 1 && n <= UINT32_MAX;
}

function decodeUtf8B64(s: string): string | null {
  try {
    return utf8Decode(b64urlDecode(s), { fatal: true, ignoreBOM: true });
  } catch {
    return null;
  }
}

export function encodeMessageId(mailbox: string, uidValidity: number, uid: number): MessageId {
  if (typeof mailbox !== 'string' || mailbox.length === 0 || !isUint32Positive(uidValidity) || !isUint32Positive(uid)) {
    throw new BridgeError('internal');
  }
  const id = `m1.${b64urlEncode(mailbox)}.${uidValidity}.${uid}`;
  if (!ID_PATTERNS.message.test(id)) throw new BridgeError('internal');
  return id;
}

/** Throws invalid_input{field:'id'} unless the id is well-formed. */
export function decodeMessageId(id: string): { mailbox: string; uidValidity: number; uid: number } {
  const bad = (): never => { throw new BridgeError('invalid_input', { field: 'id' }); };
  if (typeof id !== 'string' || !regExpTest(ID_PATTERNS.message, id)) return bad();
  const parts = id.split('.');
  if (parts.length !== 4) return bad();
  const uidValidity = Number(parts[2]);
  const uid = Number(parts[3]);
  if (!isUint32Positive(uidValidity) || !isUint32Positive(uid)) return bad();
  const mailbox = decodeUtf8B64(parts[1] ?? '');
  if (mailbox === null || mailbox.length === 0) return bad();
  return { mailbox, uidValidity, uid };
}

/** The account KIND a well-formed message id of any account belongs to; null when it matches none of the patterns. */
export function messageAccount(id: unknown): MailAccount | null {
  if (typeof id !== 'string') return null;
  if (regExpTest(ID_PATTERNS.message, id)) return 'icloud';
  if (regExpTest(ID_PATTERNS.m365Message, id)) return 'm365';
  if (regExpTest(ID_PATTERNS.gmailMessage, id)) return 'gmail';
  return null;
}

/** A Graph message id: printable ASCII without spaces (Graph ids are base64 with '-', '_', '=' or '/'), ≤ 512 chars. */
const GRAPH_ID_RE = /^[!-~]{1,512}$/;
/** A Gmail message id: lowercase hex. */
const GMAIL_ID_RE = /^[0-9a-f]{6,32}$/;

export function encodeM365MessageId(graphId: string): M365MessageId {
  if (typeof graphId !== 'string' || !GRAPH_ID_RE.test(graphId)) throw new BridgeError('internal');
  const id = `mo1.${b64urlEncode(graphId)}`;
  if (!ID_PATTERNS.m365Message.test(id)) throw new BridgeError('internal');
  return id;
}

/** Throws invalid_input{field} unless the id is a well-formed Microsoft 365 message id. */
export function decodeM365MessageId(id: string, field = 'id'): string {
  const bad = (): never => { throw new BridgeError('invalid_input', { field }); };
  if (typeof id !== 'string' || !regExpTest(ID_PATTERNS.m365Message, id)) return bad();
  const graphId = decodeUtf8B64(id.slice(4));
  if (graphId === null || !regExpTest(GRAPH_ID_RE, graphId)) return bad();
  return graphId;
}

export function encodeGmailMessageId(gmailId: string): GmailMessageId {
  if (typeof gmailId !== 'string' || !GMAIL_ID_RE.test(gmailId)) throw new BridgeError('internal');
  return `mg1.${gmailId}`;
}

/** Throws invalid_input{field} unless the id is a well-formed Gmail message id. */
export function decodeGmailMessageId(id: string, field = 'id'): string {
  if (typeof id !== 'string' || !regExpTest(ID_PATTERNS.gmailMessage, id)) throw new BridgeError('invalid_input', { field });
  return id.slice(4);
}

type PathKind = 'k1' | 'e1' | 'c1';
const PATH_PATTERN: Record<PathKind, RegExp> = { k1: ID_PATTERNS.calendar, e1: ID_PATTERNS.event, c1: ID_PATTERNS.contact };
const PATH_FIELD: Record<PathKind, string> = { k1: 'calendarId', e1: 'eventId', c1: 'id' };

/** Own keys only: `'__proto__' in PATH_PATTERN` is true and would reach Object.prototype. */
const isPathKind = (kind: unknown): kind is PathKind => typeof kind === 'string' && hasOwnProperty(PATH_PATTERN, kind);

export function encodePathId(kind: PathKind, path: string): string {
  if (!isPathKind(kind) || typeof path !== 'string' || path.length === 0) throw new BridgeError('internal');
  const id = `${kind}.${b64urlEncode(path)}`;
  if (!PATH_PATTERN[kind].test(id)) throw new BridgeError('internal');
  return id;
}

/** Shape only; dav/href.ts validates the path. Throws invalid_input{field: 'calendarId' | 'eventId' | 'id'}. */
export function decodePathId(kind: PathKind, id: string): string {
  const field = isPathKind(kind) ? PATH_FIELD[kind] : 'id';
  const bad = (): never => { throw new BridgeError('invalid_input', { field }); };
  if (!isPathKind(kind) || typeof id !== 'string' || !regExpTest(PATH_PATTERN[kind], id)) return bad();
  const path = decodeUtf8B64(id.slice(3));
  if (path === null || path.length === 0) return bad();
  return path;
}

/** 'graph' and 'gmail': mail_search pages of the linked accounts (f: folder reference, t: the provider's page token). */
export type CursorKind = 'mail' | 'cal' | 'card' | 'graph' | 'gmail';

/** A provider page token carried in a linked-account cursor (each provider re-validates its own form). */
const PAGE_TOKEN_RE = /^[A-Za-z0-9._~%+/=:!*'(),-]{1,4096}$/;
export interface CursorState { k: CursorKind; q: string; [field: string]: string | number }

/** Longest mail folder name (UTF-16 code units) a cursor carries; shared by encodeCursor and decodeCursor. */
const MAX_CURSOR_FOLDER_CHARS = 1000;

/** A mail folder name over MAX_CURSOR_FOLDER_CHARS → invalid_input{field:'cursor'} (every shorter name fits the cursor pattern). */
export function encodeCursor(s: CursorState): string {
  if (s !== null && typeof s === 'object' && s.k === 'mail' && typeof s.f === 'string' && s.f.length > MAX_CURSOR_FOLDER_CHARS) {
    throw new BridgeError('invalid_input', { field: 'cursor' });
  }
  const c = `p1.${b64urlEncode(JSON.stringify(s))}`;
  if (!ID_PATTERNS.cursor.test(c)) throw new BridgeError('internal');
  return c;
}

const HASH_RE = /^[0-9a-f]{16}$/;

function validCursorFields(s: Record<string, unknown>, kind: CursorKind): boolean {
  const keys = objectKeys(s).sort().join(',');
  if (kind === 'mail') {
    if (keys !== 'f,k,q,u,uv') return false;
    const f = s.f;
    return typeof f === 'string' && f.length > 0 && f.length <= MAX_CURSOR_FOLDER_CHARS && !regExpTest(/[\u0000\r\n]/, f)
      && typeof s.uv === 'number' && isUint32Positive(s.uv)
      && typeof s.u === 'number' && isUint32Positive(s.u);
  }
  if (kind === 'graph' || kind === 'gmail') {
    if (keys !== 'f,k,q,t') return false;
    const f = s.f;
    return typeof f === 'string' && f.length > 0 && f.length <= MAX_CURSOR_FOLDER_CHARS && !regExpTest(/[\u0000-\u001f\u007f]/, f)
      && typeof s.t === 'string' && regExpTest(PAGE_TOKEN_RE, s.t);
  }
  if (keys !== 'k,o,q') return false;
  return typeof s.o === 'number' && isInteger(s.o) && s.o >= 0 && s.o <= 1_000_000;
}

/** The kind a cursor claims (for routing only: decodeCursor still validates it in full); null when unreadable. */
export function cursorKindOf(c: unknown): CursorKind | null {
  if (typeof c !== 'string' || !regExpTest(ID_PATTERNS.cursor, c)) return null;
  const json = decodeUtf8B64(c.slice(3));
  if (json === null) return null;
  try {
    const k: unknown = (jsonParse(json) as { k?: unknown } | null)?.k;
    return k === 'mail' || k === 'cal' || k === 'card' || k === 'graph' || k === 'gmail' ? k : null;
  } catch {
    return null;
  }
}

/** Throws invalid_input{field:'cursor'} on any malformation or kind/query mismatch. */
export function decodeCursor(c: string, kind: CursorKind, queryHash: string): CursorState {
  const bad = (): never => { throw new BridgeError('invalid_input', { field: 'cursor' }); };
  if (typeof c !== 'string' || !regExpTest(ID_PATTERNS.cursor, c)) return bad();
  const json = decodeUtf8B64(c.slice(3));
  if (json === null) return bad();
  let parsed: unknown;
  try {
    parsed = jsonParse(json);
  } catch {
    return bad();
  }
  if (typeof parsed !== 'object' || parsed === null || isArray(parsed)) return bad();
  const s = parsed as Record<string, unknown>;
  if (s.k !== kind || typeof s.q !== 'string' || !regExpTest(HASH_RE, s.q) || s.q !== queryHash) return bad();
  if (!validCursorFields(s, kind)) return bad();
  return s as CursorState;
}

/**
 * Canonical JSON: object keys sorted recursively, `undefined` dropped (as JSON.stringify), top-level `omit` keys removed.
 * D6b: the array test, the key list and the serializer are the captured built-ins (src/core/intrinsics.ts), so a later
 * reassignment of `Array.isArray`, `Object.keys` or `JSON.stringify` cannot change a query hash; the output is unchanged
 * for every input.
 */
export function canonicalJson(value: unknown, omit: readonly string[] = []): string {
  const norm = (v: unknown, top: boolean): unknown => {
    if (isArray(v)) return v.map((x) => (x === undefined ? null : norm(x, false)));
    if (v !== null && typeof v === 'object') {
      const o = v as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      for (const k of objectKeys(o).sort()) {
        if (top && omit.includes(k)) continue;
        const x = o[k];
        if (x === undefined || typeof x === 'function' || typeof x === 'symbol') continue;
        out[k] = norm(x, false);
      }
      return out;
    }
    return v;
  };
  return jsonStringify(norm(value, true)) ?? 'null';
}

/** 16 hex of sha256(canonical JSON: sorted keys, no cursor/limit). */
export async function queryHash(query: unknown): Promise<string> {
  return (await sha256Hex(canonicalJson(query, ['cursor', 'limit']))).slice(0, 16);
}
