// The v2 global-id CODEC (GATEWAY-DESIGN §9.4, GATEWAY-CONTRACTS C§1 "Global ids"; D4c-mail plan §2.5; D6b plan §1, §3).
// Since D6b the tool layer (src/gateway/tools.ts) emits second-format ids and accepts only them: it decodes every declared
// input id to today's legacy form at the tool boundary (src/gateway/resolve.ts) and encodes every declared output id with
// encodeGlobalId (below) after the call; inside the gateway (operations, call entries, idempotency rows, audit rows,
// backups, per-account cursors) the legacy forms are kept, so the services, the idempotency fingerprint and the audit row
// see exactly what they saw before D6b. The encoder is the exact inverse of the decoder on the legacy corpora; a first-
// format id at a tool is stale_id (isLegacyFormat). translateStoredV1 is the same encoder over stored `icloud` rows.
//
// THE FORMS (pinned by test/unit/gateway/ids.test.ts; the tool surface emits exactly these):
//   m2.icloud.<b64url(L)>  L = an IMAP message local id (src/protocols/imap/local-id.ts): `<b64url(mailbox)>.<uv>.<uid>`,
//                          today's `m1.` payload byte for byte           -> `m1.` + L
//   m2.m365.<b64url(G)>    G = the Microsoft Graph message id             -> `mo1.` + b64url(G) (today's payload, unchanged)
//   m2.gmail.<b64url(H)>   H = the Gmail message id (lowercase hex)       -> `mg1.` + H
//   f2.icloud.<b64url(C)>  C = an IMAP container local id: b64url(utf8 canonical mailbox name), INBOX spelled `INBOX`
//                          -> the canonical mailbox name (today's `folder` / `moveTo` string)
// D6b adds: a folder of a linked account (`f2.m365.…`, `f2.gmail.…`), whose local is the listed container's `local`
// (resolved against a listing inside the call, src/gateway/resolve.ts resolveContainerRef), and the generic
// decodeGlobalIdOf / encodeGlobalId over every kind (`k2.`/`e2.`/`c2.` with payload up to 1,400). `p2.` cursors are not ids
// (src/gateway/cursors.ts). The calendar kinds `k2.` and `e2.` also keep their own decoders at the end of this file.
//
// ACCOUNTS. The account segment names the account exactly as the gateway names it: `icloud` (the session account of
// src/gateway/accounts.ts) and, since Run 2 S2, any number of Google and Microsoft accounts declared on the owner panel,
// each with its own id. Which FIRST FORMAT an account's ids take (`m1.`, `mo1.` or `mg1.`) is its mail binding's provider
// KIND (core/ids.ts MailAccountKind), never its name: every function below takes an `AccountKindOf` resolver. The tool
// boundary (src/gateway/resolve.ts, src/gateway/tools.ts) passes the visible bindings' kinds (accountKindOf in
// src/gateway/accounts.ts); without a resolver the account is read as named after its kind (`icloud`, `m365`, `gmail`:
// the accounts of before S2), which only the input-only decoders and the tests use. The tables below are keyed by the
// kind, so a new kind cannot be added there without being decided here. Whether an account is ENABLED is not decided
// here: a v2 id maps to the same legacy id as before, and the tool answers it exactly as it answers that legacy id.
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
import { BridgeError } from '../core/errors';
import { decodeGmailMessageId, decodeM365MessageId, decodePathId, ID_PATTERNS, type MailAccount, type MailAccountKind } from '../core/ids';
import { freeze, regExpExec, regExpTest, utf8Decode } from '../core/intrinsics';
import { isValidPath } from '../protocols/dav/href';
import { canonicalMailbox, packMailboxLocal, unpackMailboxLocal, unpackMessageLocal } from '../protocols/imap/local-id';

/** The id kinds this decoder knows, with their letters (the mail category module's idKinds, tied by a test). */
export const V2_ID_KINDS: { readonly message: 'm'; readonly folder: 'f' } = freeze({ message: 'm', folder: 'f' } as const);
export type V2IdKind = keyof typeof V2_ID_KINDS;

/** The account KINDS a v2 id of each id kind may name (keyed by MailAccountKind: every mail account kind is decided). */
const ACCEPTS: { readonly [K in V2IdKind]: { readonly [A in MailAccount]: boolean } } = freeze({
  message: freeze({ icloud: true, m365: true, gmail: true }),
  folder: freeze({ icloud: true, m365: false, gmail: false }),
});

/** The account KINDS a v2 MESSAGE id may name, and those the input-only v2 FOLDER decoder maps (legacyFolderFromV2). */
export const V2_MESSAGE_ACCOUNTS: readonly MailAccount[] = freeze(['icloud', 'm365', 'gmail'] as MailAccount[]);
export const V2_FOLDER_ACCOUNTS: readonly MailAccount[] = freeze(['icloud'] as MailAccount[]);

/** A decoded v2 id: its kind, its account (any account id; its mail kind came from the resolver) and the connector's local id
 *  (a fresh frozen object). */
export interface GlobalIdParts { readonly kind: V2IdKind; readonly account: string; readonly local: string }

/**
 * The mail account KIND of an account id (its mail binding's provider kind), or null when the account has no mail binding
 * this module maps. The tool boundary builds it from the visible bindings (src/gateway/accounts.ts accountKindOf).
 */
export type AccountKindOf = (account: string) => MailAccountKind | null;

/** The default resolver: an account named after its kind (`icloud`, `m365`, `gmail`), the accounts of before Run 2 S2. */
export function kindByName(account: string): MailAccountKind | null {
  return account === 'icloud' || account === 'm365' || account === 'gmail' ? account : null;
}

/** `kindOf(account)` when it answers a known kind (a throwing or odd resolver is null). Never throws. */
function kindVia(kindOf: AccountKindOf, account: string): MailAccountKind | null {
  let k: unknown;
  try {
    k = kindOf(account);
  } catch {
    return null;
  }
  return k === 'icloud' || k === 'm365' || k === 'gmail' ? k : null;
}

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

/** True when `local` is a well-formed local id of an account of kind `account` for `kind` (the connector's own rules, as today). */
function wellFormedLocal(kind: V2IdKind, account: MailAccount, local: string): boolean {
  if (kind === 'folder') return account === 'icloud' && unpackMailboxLocal(local) !== null;
  if (account === 'icloud') return unpackMessageLocal(local) !== null;
  return legacyMessage(account, local) !== null;
}

/** The legacy message id for a well-formed local id of an account of kind `account`, or null; it always matches today's legacy pattern. */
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
 * exactly such an id (another letter or version, an account `accountKind` maps to no kind, a non-canonical or invalid
 * payload, a local id its connector would refuse) is null.
 */
export function decodeGlobalId(value: unknown, accountKind: AccountKindOf = kindByName): GlobalIdParts | null {
  if (typeof value !== 'string' || value.length > MAX_GLOBAL_ID_CHARS) return null;
  const m = regExpExec(GLOBAL_ID, value);
  if (m === null) return null;
  const kind = kindOf(m[1] ?? '');
  const account = m[2] ?? '';
  const k = kindVia(accountKind, account);
  if (kind === null || k === null || !ACCEPTS[kind][k]) return null;
  const local = canonicalText(m[3] ?? '');
  if (local === null || !wellFormedLocal(kind, k, local)) return null;
  return freeze({ kind, account, local });
}

/**
 * Today's legacy form of a decoded v2 id: a message id (`m1.`, `mo1.`, `mg1.`) or, for an iCloud folder, the canonical
 * mailbox name. Null for anything this step does not map (a linked folder) or for parts that are not well-formed.
 */
export function legacyFromV2(parts: GlobalIdParts, accountKind: AccountKindOf = kindByName): string | null {
  if (typeof parts !== 'object' || parts === null) return null;
  const { kind, account, local } = parts;
  if ((kind !== 'message' && kind !== 'folder') || typeof local !== 'string') return null;
  const a = typeof account === 'string' ? kindVia(accountKind, account) : null;
  if (a === null || !ACCEPTS[kind][a]) return null;
  if (kind === 'folder') return unpackMailboxLocal(local);
  return legacyMessage(a, local);
}

/**
 * The legacy message id a v2 MESSAGE id stands for, or null. `scope` 'icloud' accepts only ids of an account of kind
 * `icloud` (`m1.`); 'any' accepts every kind.
 */
export function legacyMessageIdFromV2(value: unknown, scope: 'icloud' | 'any', accountKind: AccountKindOf = kindByName): string | null {
  const p = decodeGlobalId(value, accountKind);
  if (p === null || p.kind !== 'message' || (scope === 'icloud' && kindVia(accountKind, p.account) !== 'icloud')) return null;
  return legacyFromV2(p, accountKind);
}

/** The mailbox name a v2 iCloud FOLDER id stands for, or null (a REST account's folder is not mapped by this decoder). */
export function legacyFolderFromV2(value: unknown, accountKind: AccountKindOf = kindByName): string | null {
  const p = decodeGlobalId(value, accountKind);
  if (p === null || p.kind !== 'folder' || kindVia(accountKind, p.account) !== 'icloud') return null;
  return legacyFromV2(p, accountKind);
}

// =====================================================================================================================
// Calendar and event ids: decoded on input only, exactly like the mail ids above
//
// THE FORMS ACCEPTED NOW (pinned by test/unit/gateway/ids.test.ts, because the next tool surface must emit exactly these):
//   k2.icloud.<P>  P = b64url(utf8 calendar collection path): today's `k1.` payload byte for byte  -> `k1.` + P
//   e2.icloud.<P>  P = b64url(utf8 event resource path): today's `e1.` payload byte for byte       -> `e1.` + P
// A second-format id names exactly the resource of the first-format id of the same path. The calendar tools' input schemas
// (src/mcp/schemas.ts CalendarIdZ, EventIdZ) translate it before today's schema validates it, so the calendar service, the
// idempotency fingerprint and the audit row see only the first-format id. Nothing emits this form.
//
// ACCOUNTS. `icloud` only: today's calendar tools serve the legacy iCloud account alone (the calendar call entry maps that
// account, and no other, to its connector). An id naming any other account is not translated.
//
// STRICTNESS. Exact prefix and separators (one regular expression, executed with the captured RegExp exec); the payload in
// today's `k1.`/`e1.` payload grammar (`[A-Za-z0-9_-]{4,1400}`, so every length cap is today's); canonical base64url and
// valid UTF-8 (canonicalText above); the decoded path well-formed for the calendar connector, whose locals are DAV paths:
// it passes the DAV path rules (isValidPath, src/protocols/dav/href.ts: the first rule the calendar service applies to a
// decoded id) and ends as its kind must (a calendar collection with '/', an event resource with '.ics' in any letter case;
// every id the calendar tools return has such a path); and the first-format id matching today's pattern and decoding back
// to the same path with today's decoder. A value that is not accepted is null (nothing throws, nothing is echoed), and the
// schema then refuses the string as given, exactly as it refuses any other malformed id of that field today.
//
// KIND LETTERS. `k` and `e` are the calendar category module's id kinds (src/categories/calendar/module.ts idKinds),
// restated here, not imported, for the reason given for `m` and `f` in the header; test/unit/gateway/ids.test.ts ties
// the two. decodeGlobalId above decodes the mail kinds only and refuses these letters.

/** The calendar id kinds decoded here, with their letters (the calendar category module's idKinds, tied by a test). */
export const V2_CALENDAR_ID_KINDS: { readonly calendar: 'k'; readonly event: 'e' } = freeze({ calendar: 'k', event: 'e' } as const);

/** `<k|e>2.icloud.<payload>`, the payload in today's `k1.`/`e1.` grammar. Module-private (see GLOBAL_ID). */
const CALENDAR_GLOBAL_ID = /^([ke])2\.icloud\.([A-Za-z0-9_-]{4,1400})$/;
/** The longest input examined at all (letter, version, dot, `icloud`, dot, payload). */
const MAX_CALENDAR_GLOBAL_ID_CHARS = 1 + 1 + 1 + 6 + 1 + 1400;
const CALENDAR_PATH_END = /\/$/;
const EVENT_PATH_END = /\.ics$/i;

/** The first-format id a second-format id of `kind` stands for, or null (see the section header). */
function legacyPathIdFromV2(value: unknown, kind: 'calendar' | 'event'): string | null {
  if (typeof value !== 'string' || value.length > MAX_CALENDAR_GLOBAL_ID_CHARS) return null;
  const m = regExpExec(CALENDAR_GLOBAL_ID, value);
  if (m === null || m[1] !== V2_CALENDAR_ID_KINDS[kind]) return null;
  const payload = m[2] ?? '';
  const path = canonicalText(payload);
  if (path === null || !isValidPath(path) || !regExpTest(kind === 'calendar' ? CALENDAR_PATH_END : EVENT_PATH_END, path)) return null;
  const legacyKind = kind === 'calendar' ? 'k1' : 'e1';
  const id = `${legacyKind}.${payload}`;
  try {
    return regExpTest(kind === 'calendar' ? ID_PATTERNS.calendar : ID_PATTERNS.event, id) && decodePathId(legacyKind, id) === path ? id : null;
  } catch {
    return null;
  }
}

/** The first-format calendar id (`k1.`) that `k2.icloud.<b64url(path)>` stands for, or null. */
export function legacyCalendarIdFromV2(value: unknown): string | null {
  return legacyPathIdFromV2(value, 'calendar');
}

/** The first-format event id (`e1.`) that `e2.icloud.<b64url(path)>` stands for, or null. */
export function legacyEventIdFromV2(value: unknown): string | null {
  return legacyPathIdFromV2(value, 'event');
}

// =====================================================================================================================
// Contact ids: decoded on input only, the contacts twin of the calendar section above
//
//   c2.icloud.<P>  P = b64url(utf8 card resource path): today's `c1.` payload byte for byte  -> `c1.` + P
//
// Every rule of the calendar twin applies (exact prefix, `icloud` only, today's payload grammar, canonical base64url and
// valid UTF-8, the DAV path rules, and the first-format id decoding back to the same path), with the ending of a card
// resource, '.vcf' in any letter case (every id the contacts tools return has such a path). The contacts tools' input
// schemas (src/mcp/schemas.ts ContactIdZ) translate it before today's schema validates it, so the contacts service sees
// only the first-format id. Nothing emits this form. `c` is the contacts category module's id kind (restated, not imported).

/** The contact id kind decoded here, with its letter (the contacts category module's id kind). */
export const V2_CONTACT_ID_KINDS: { readonly contact: 'c' } = freeze({ contact: 'c' } as const);

const CONTACT_GLOBAL_ID = /^c2\.icloud\.([A-Za-z0-9_-]{4,1400})$/;
const CONTACT_PATH_END = /\.vcf$/i;

/** The first-format contact id (`c1.`) that `c2.icloud.<b64url(path)>` stands for, or null. */
export function legacyContactIdFromV2(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > MAX_CALENDAR_GLOBAL_ID_CHARS) return null;
  const m = regExpExec(CONTACT_GLOBAL_ID, value);
  if (m === null) return null;
  const payload = m[1] ?? '';
  const path = canonicalText(payload);
  if (path === null || !isValidPath(path) || !regExpTest(CONTACT_PATH_END, path)) return null;
  const id = `c1.${payload}`;
  try {
    return regExpTest(ID_PATTERNS.contact, id) && decodePathId('c1', id) === path ? id : null;
  } catch {
    return null;
  }
}

// =====================================================================================================================
// D6b: the second format at the tool boundary, both directions (plan §1, §3; GATEWAY-DESIGN §9.4; C§1 as amended by plan
// §8 item 2: payload 2..1400 characters, the D4c calendar/contact forms canonical)
//
// The gateway keeps today's (first-format) ids inside: operations, call entries, idempotency rows, audit rows, backups
// and per-account cursors. The tool boundary translates with the pinned two-way mapping below, which EXTENDS the
// input-only decoders above without changing them:
//   message   m1.<L>          <-> m2.icloud.<b64url(L)>      (L = today's m1 payload, an IMAP message local id)
//             mo1.<b64url(G)> <-> m2.m365.<b64url(G)>        (G = the Graph message id; the payload is the same text)
//             mg1.<H>         <-> m2.gmail.<b64url(H)>       (H = the Gmail message id)
//   folder    <mailbox name>  <-> f2.icloud.<b64url(C)>      (C = packMailboxLocal(name), the listing's `local`)
//             <local>         <-> f2.m365.<b64url(local)>, f2.gmail.<b64url(local)>   (the listed container's `local`,
//                                                            a LocalId: printable ASCII without space, 1..1000)
//   calendar  k1.<P>          <-> k2.<account>.<P>           (P = b64url(collection path), today's payload byte for byte)
//   event     e1.<P>          <-> e2.<account>.<P>
//   contact   c1.<P>          <-> c2.<account>.<P>
// Message and folder ids exist for accounts of the three mail KINDS (a message id's first format names the provider kind;
// the account resolver says which kind an account is, see ACCOUNTS above); calendar, event and contact ids for any
// account id (their first format is account-free; the account travels beside it). Whether an account is visible is
// decided by the caller (src/gateway/resolve.ts), never here. encodeGlobalId(kind, account, x, k) is defined exactly where
// decodeGlobalIdOf(…, k) maps some id back to x for that kind and account, and then
// decodeGlobalIdOf(kind, encodeGlobalId(kind, account, x, k), k) = {account, legacy: x} (an iCloud mailbox name is first
// made canonical: any spelling of INBOX is `INBOX`). test/unit/gateway/ids.test.ts pins it.

/** The id kinds of the tool layer (src/gateway/tools.ts IdKind, restated so this module imports nothing of the tool layer). */
export type GlobalIdKind = 'message' | 'folder' | 'calendar' | 'event' | 'contact';

/** Every kind's letter: the category modules' idKinds (mail m/f, calendar k/e, contacts c), tied by a test. */
export const GLOBAL_ID_LETTERS: { readonly [K in GlobalIdKind]: string } = freeze({
  message: 'm', folder: 'f', calendar: 'k', event: 'e', contact: 'c',
} as const);

/**
 * The generic second-format grammar over every letter: `<letter>2.<account>.<payload>`, account `[a-z][a-z0-9-]{1,30}`,
 * payload 2..1400 base64url characters. Module-private (see GLOBAL_ID).
 */
const ANY_GLOBAL_ID = /^([mfkec])2\.([a-z][a-z0-9-]{1,30})\.([A-Za-z0-9_-]{2,1400})$/;
/** The longest input examined at all. */
const MAX_ANY_GLOBAL_ID_CHARS = 1 + 1 + 1 + 31 + 1 + 1400;
/** A linked container's local id (the DTO's LocalId rule, src/gateway/dto-common.ts). */
const LINKED_LOCAL = /^[\x21-\x7e]{1,1000}$/;

type PathKind = 'calendar' | 'event' | 'contact';
const PATH_PREFIX: { readonly [K in PathKind]: 'k1' | 'e1' | 'c1' } = freeze({ calendar: 'k1', event: 'e1', contact: 'c1' } as const);

function isGlobalIdKind(k: unknown): k is GlobalIdKind {
  return k === 'message' || k === 'folder' || k === 'calendar' || k === 'event' || k === 'contact';
}

/** The first-format id and path of a calendar/event/contact payload (today's grammar and decoder, the DAV path rules). */
function legacyPathId(kind: PathKind, payload: string): { readonly id: string; readonly path: string } | null {
  const prefix = PATH_PREFIX[kind];
  const path = canonicalText(payload);
  const end = kind === 'calendar' ? CALENDAR_PATH_END : kind === 'event' ? EVENT_PATH_END : CONTACT_PATH_END;
  if (path === null || !isValidPath(path) || !regExpTest(end, path)) return null;
  const id = `${prefix}.${payload}`;
  const pattern = kind === 'calendar' ? ID_PATTERNS.calendar : kind === 'event' ? ID_PATTERNS.event : ID_PATTERNS.contact;
  try {
    return regExpTest(pattern, id) && decodePathId(prefix, id) === path ? { id, path } : null;
  } catch {
    return null;
  }
}

/**
 * The account, connector local and first-format value of a second-format id of `kind`, or null. Never throws, never
 * echoes. `local` is what the payload carries: the message local id; a container's listing `local` (iCloud: the packed
 * mailbox local; linked: the provider's container local); the DAV path.
 */
export function decodeGlobalIdParts(kind: GlobalIdKind, value: unknown, accountKind: AccountKindOf = kindByName):
  { readonly account: string; readonly local: string; readonly legacy: string } | null {
  if (!isGlobalIdKind(kind) || typeof value !== 'string' || value.length > MAX_ANY_GLOBAL_ID_CHARS) return null;
  const m = regExpExec(ANY_GLOBAL_ID, value);
  if (m === null || m[1] !== GLOBAL_ID_LETTERS[kind]) return null;
  const account = m[2] ?? '';
  const payload = m[3] ?? '';
  if (kind === 'calendar' || kind === 'event' || kind === 'contact') {
    const p = legacyPathId(kind, payload);
    return p === null ? null : freeze({ account, local: p.path, legacy: p.id });
  }
  const mailAccount = kindVia(accountKind, account);
  if (mailAccount === null) return null;
  const local = canonicalText(payload);
  if (local === null) return null;
  if (kind === 'message') {
    const legacy = wellFormedLocal('message', mailAccount, local) ? legacyMessage(mailAccount, local) : null;
    return legacy === null ? null : freeze({ account, local, legacy });
  }
  if (mailAccount === 'icloud') {
    const name = unpackMailboxLocal(local);
    return name === null ? null : freeze({ account, local, legacy: name });
  }
  return regExpTest(LINKED_LOCAL, local) ? freeze({ account, local, legacy: local }) : null;
}

/** The account and first-format value of a second-format id of `kind`, or null. Never throws. */
export function decodeGlobalIdOf(kind: GlobalIdKind, value: unknown, accountKind: AccountKindOf = kindByName):
  { readonly account: string; readonly legacy: string } | null {
  const p = decodeGlobalIdParts(kind, value, accountKind);
  return p === null ? null : freeze({ account: p.account, legacy: p.legacy });
}

/** The account segment of a value in the generic second-format grammar (any kind letter), or null. Never throws. */
export function globalIdAccount(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > MAX_ANY_GLOBAL_ID_CHARS) return null;
  const m = regExpExec(ANY_GLOBAL_ID, value);
  return m === null ? null : (m[2] ?? null);
}

/**
 * The second-format id of a first-format value of `account` (see the section header): the exact inverse of
 * decodeGlobalIdOf (checked on every call by decoding the result). Throws BridgeError('internal') on a value or account
 * it cannot map; never echoes it.
 */
export function encodeGlobalId(kind: GlobalIdKind, account: string, legacy: string, accountKind: AccountKindOf = kindByName): string {
  const fail = (): never => { throw new BridgeError('internal'); };
  if (!isGlobalIdKind(kind) || typeof account !== 'string' || typeof legacy !== 'string') return fail();
  let payload: string | null = null;
  let expect = legacy;
  if (kind === 'calendar' || kind === 'event' || kind === 'contact') {
    const prefix = `${PATH_PREFIX[kind]}.`;
    if (legacy.startsWith(prefix)) payload = legacy.slice(prefix.length);
  } else {
    const a = kindVia(accountKind, account);
    if (a === null) return fail();
    if (kind === 'message') {
      if (a === 'icloud' && legacy.startsWith('m1.')) payload = b64urlEncode(legacy.slice(3));
      else if (a === 'm365' && legacy.startsWith('mo1.')) payload = legacy.slice(4);
      else if (a === 'gmail' && legacy.startsWith('mg1.')) payload = b64urlEncode(legacy.slice(4));
    } else if (a === 'icloud') {
      const local = packMailboxLocal(legacy);
      if (local !== null) {
        payload = b64urlEncode(local);
        expect = canonicalMailbox(legacy);
      }
    } else if (regExpTest(LINKED_LOCAL, legacy)) {
      payload = b64urlEncode(legacy);
    }
  }
  if (payload === null) return fail();
  const id = `${GLOBAL_ID_LETTERS[kind]}2.${account}.${payload}`;
  const back = decodeGlobalIdOf(kind, id, accountKind);
  if (back === null || back.account !== account || back.legacy !== expect) return fail();
  return id;
}

/**
 * True for a first-format id or cursor: a value matching today's full pattern of `m1.`, `mo1.`, `mg1.`, `k1.`, `e1.`,
 * `c1.` or `p1.` (the caller answers stale_id{reason:'legacy_format'}). Never throws.
 */
export function isLegacyFormat(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  return regExpTest(ID_PATTERNS.anyMessage, value) || regExpTest(ID_PATTERNS.calendar, value) || regExpTest(ID_PATTERNS.event, value)
    || regExpTest(ID_PATTERNS.contact, value) || regExpTest(ID_PATTERNS.cursor, value);
}

/**
 * A stored first-format iCloud id in the second format (GATEWAY-DESIGN §13.6): `m1.` → `m2.icloud.`, `k1.`/`e1.`/`c1.`
 * → `k2.`/`e2.`/`c2.icloud.`. Anything else (a linked `mo1.`/`mg1.` id, a mailbox name, a malformed or second-format
 * value, any other text) is returned unchanged. Never throws.
 */
export function translateStoredV1(value: string): string {
  if (typeof value !== 'string') return value;
  const kind: GlobalIdKind | null = value.startsWith('m1.') ? 'message' : value.startsWith('k1.') ? 'calendar'
    : value.startsWith('e1.') ? 'event' : value.startsWith('c1.') ? 'contact' : null;
  if (kind === null) return value;
  try {
    return encodeGlobalId(kind, 'icloud', value);
  } catch {
    return value;
  }
}
