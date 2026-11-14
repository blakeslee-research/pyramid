// The v2 global-id DECODER (GATEWAY-DESIGN §9.4, GATEWAY-CONTRACTS C§1 "Global ids"; D4c-mail plan §2.5). It decodes and
// never encodes: nothing emits a v2 id until the new tool surface, so every id and cursor a tool returns is still today's
// legacy form. The tool input schemas (src/mcp/schemas.ts) run it at the tool boundary and translate an accepted v2 id to
// the legacy form BEFORE the legacy schema validates it, so the services, the idempotency fingerprint and the audit row see
// exactly what they see for the legacy input.
//
// THE FORMS ACCEPTED NOW (pinned by test/unit/gateway/ids.test.ts, because the next tool surface must emit exactly these):
//   m2.icloud.<b64url(L)>  L = an IMAP message local id (src/protocols/imap/local-id.ts): `<b64url(mailbox)>.<uv>.<uid>`,
//                          today's `m1.` payload byte for byte           -> `m1.` + L
//   m2.m365.<b64url(G)>    G = the Microsoft Graph message id             -> `mo1.` + b64url(G) (today's payload, unchanged)
//   m2.gmail.<b64url(H)>   H = the Gmail message id (lowercase hex)       -> `mg1.` + H
//   f2.icloud.<b64url(C)>  C = an IMAP container local id: b64url(utf8 canonical mailbox name), INBOX spelled `INBOX`
//                          -> the canonical mailbox name (today's `folder` / `moveTo` string)
// Nothing else decodes: a folder of a linked account (`f2.m365.…`, `f2.gmail.…`) is not mapped in this step (container
// resolution against a listing arrives with the new tool surface), another kind letter or version is not a v2 id here, and
// `p2.` cursors are not ids at all (the cursor schema refuses them as invalid_input{cursor}).
//
// ACCOUNTS. The account segment names the account exactly as the gateway names it: `icloud` (the session account of
// src/gateway/accounts.ts) and the linked accounts, whose account id is their provider kind (`m365`, `gmail`). They are
// the closed list core/ids.ts calls MailAccount; the tables below are keyed by that type, so a new mail account cannot be
// added there without being decided here. Whether an account is ENABLED is not decided here: a v2 id maps to the same
// legacy id as before, and the tool answers it exactly as it answers that legacy id (disabled, not_found, …).
//
// STRICTNESS. Exact prefix and separators (one regular expression, executed with the captured RegExp exec); canonical
// base64url only (no padding, only the url-safe alphabet, no stray trailing bits, re-encoding gives the same text); valid
// UTF-8 (decoded with the captured TextDecoder, fatal); the local id well-formed for its connector (the local-id module's
// unpack functions, today's Graph and Gmail decoders); the legacy result matching today's legacy pattern, so every length
// cap is today's. Every function answers null for anything it does not accept; nothing throws, nothing is echoed.
//
// KIND LETTERS. `m` and `f` are the mail category module's id kinds (src/categories/mail/module.ts idKinds); they are
// restated here, not imported, so the MCP layer's import closure does not load the category module (its DTO schemas, the
// category kit and the gateway kit) on every request. test/unit/gateway/ids.test.ts ties the two.
import { b64urlDecode, b64urlEncode } from '../core/crypto';
import { decodeGmailMessageId, decodeM365MessageId, ID_PATTERNS, type MailAccount } from '../core/ids';
import { freeze, regExpExec, regExpTest, utf8Decode } from '../core/intrinsics';
import { unpackMailboxLocal, unpackMessageLocal } from '../protocols/imap/local-id';

/** The id kinds this decoder knows, with their letters (the mail category module's idKinds, tied by a test). */
export const V2_ID_KINDS: { readonly message: 'm'; readonly folder: 'f' } = freeze({ message: 'm', folder: 'f' } as const);
export type V2IdKind = keyof typeof V2_ID_KINDS;

/** The accounts a v2 id of each kind may name in this step (keyed by MailAccount: every mail account is decided). */
const ACCEPTS: { readonly [K in V2IdKind]: { readonly [A in MailAccount]: boolean } } = freeze({
  message: freeze({ icloud: true, m365: true, gmail: true }),
  folder: freeze({ icloud: true, m365: false, gmail: false }),
});

/** The accounts a v2 MESSAGE id may name, and those a v2 FOLDER id may name, in this step. */
export const V2_MESSAGE_ACCOUNTS: readonly MailAccount[] = freeze(['icloud', 'm365', 'gmail'] as MailAccount[]);
export const V2_FOLDER_ACCOUNTS: readonly MailAccount[] = freeze(['icloud'] as MailAccount[]);

/** A decoded v2 id: its kind, its account and the connector's local id (a fresh frozen object). */
export interface GlobalIdParts { readonly kind: V2IdKind; readonly account: MailAccount; readonly local: string }

/**
 * `<letter>2.<account>.<b64url>`: the C§1 grammar (account `[a-z][a-z0-9-]{1,30}`, payload 2..1336 base64url characters,
 * the b64url form of a LocalId of at most 1000 characters) restricted to this step's letters. Module-private: an exported
 * regular expression could be changed in place by its holder.
 */
const GLOBAL_ID = /^([mf])2\.([a-z][a-z0-9-]{1,30})\.([A-Za-z0-9_-]{2,1336})$/;
/** The longest input examined at all (letter, version, dot, account, dot, payload). */
const MAX_GLOBAL_ID_CHARS = 1 + 1 + 1 + 31 + 1 + 1336;

function kindOf(letter: string): V2IdKind | null {
  return letter === V2_ID_KINDS.message ? 'message' : letter === V2_ID_KINDS.folder ? 'folder' : null;
}

function accountOf(name: string): MailAccount | null {
  return name === 'icloud' || name === 'm365' || name === 'gmail' ? name : null;
}

/** The UTF-8 text a canonical base64url payload encodes, or null (malformed, non-canonical or invalid UTF-8). */
function canonicalText(payload: string): string | null {
  let text: string;
  try {
    text = utf8Decode(b64urlDecode(payload), { fatal: true, ignoreBOM: true });
  } catch {
    return null;
  }
  // b64urlDecode already refuses padding, other alphabets and stray trailing bits; re-encoding proves the one encoding.
  return b64urlEncode(text) === payload ? text : null;
}

/** True when `local` is a well-formed local id of `account` for `kind` (the connector's own rules, as today). */
function wellFormedLocal(kind: V2IdKind, account: MailAccount, local: string): boolean {
  if (kind === 'folder') return account === 'icloud' && unpackMailboxLocal(local) !== null;
  if (account === 'icloud') return unpackMessageLocal(local) !== null;
  return legacyMessage(account, local) !== null;
}

/** The legacy message id for a well-formed local id of `account`, or null; it always matches today's legacy pattern. */
function legacyMessage(account: MailAccount, local: string): string | null {
  try {
    if (account === 'icloud') {
      const id = `m1.${local}`;
      return unpackMessageLocal(local) !== null && regExpTest(ID_PATTERNS.message, id) ? id : null;
    }
    if (account === 'm365') {
      const id = `mo1.${b64urlEncode(local)}`;
      return regExpTest(ID_PATTERNS.m365Message, id) && decodeM365MessageId(id) === local ? id : null;
    }
    const id = `mg1.${local}`;
    return regExpTest(ID_PATTERNS.gmailMessage, id) && decodeGmailMessageId(id) === local ? id : null;
  } catch {
    return null;
  }
}

/**
 * The parts of a v2 global id of a kind and account this step supports, or null. Never throws; a value that is not
 * exactly such an id (another letter or version, an unknown account, a non-canonical or invalid payload, a local id its
 * connector would refuse) is null.
 */
export function decodeGlobalId(value: unknown): GlobalIdParts | null {
  if (typeof value !== 'string' || value.length > MAX_GLOBAL_ID_CHARS) return null;
  const m = regExpExec(GLOBAL_ID, value);
  if (m === null) return null;
  const kind = kindOf(m[1] ?? '');
  const account = accountOf(m[2] ?? '');
  if (kind === null || account === null || !ACCEPTS[kind][account]) return null;
  const local = canonicalText(m[3] ?? '');
  if (local === null || !wellFormedLocal(kind, account, local)) return null;
  return freeze({ kind, account, local });
}

/**
 * Today's legacy form of a decoded v2 id: a message id (`m1.`, `mo1.`, `mg1.`) or, for an iCloud folder, the canonical
 * mailbox name. Null for anything this step does not map (a linked folder) or for parts that are not well-formed.
 */
export function legacyFromV2(parts: GlobalIdParts): string | null {
  if (typeof parts !== 'object' || parts === null) return null;
  const { kind, account, local } = parts;
  if ((kind !== 'message' && kind !== 'folder') || typeof local !== 'string') return null;
  const a = typeof account === 'string' ? accountOf(account) : null;
  if (a === null || !ACCEPTS[kind][a]) return null;
  if (kind === 'folder') return unpackMailboxLocal(local);
  return legacyMessage(a, local);
}

/**
 * The legacy message id a v2 MESSAGE id stands for, or null. `scope` 'icloud' accepts only iCloud message ids (the fields
 * that take only `m1.` ids today: mail_update ids, replyToId, forwardId); 'any' accepts every account (mail_get,
 * mail_get_attachment).
 */
export function legacyMessageIdFromV2(value: unknown, scope: 'icloud' | 'any'): string | null {
  const p = decodeGlobalId(value);
  if (p === null || p.kind !== 'message' || (scope === 'icloud' && p.account !== 'icloud')) return null;
  return legacyFromV2(p);
}

/** The mailbox name a v2 iCloud FOLDER id stands for, or null (a linked folder is not mapped in this step). */
export function legacyFolderFromV2(value: unknown): string | null {
  const p = decodeGlobalId(value);
  if (p === null || p.kind !== 'folder' || p.account !== 'icloud') return null;
  return legacyFromV2(p);
}
