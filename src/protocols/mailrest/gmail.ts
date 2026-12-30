// The pure pieces of Gmail API v1 mail reading (DESIGN §14.5), shared by the gmail-mail connector
// (src/connectors/gmail-mail/index.ts) and, for its exported constants, by the facade src/linked/gmail.ts. MOVED from
// src/linked/gmail.ts at commit 20dd784 with the same behaviour: the label, page-token and message-id patterns, the
// role-label table and All Mail, the request paths with today's encoding and key order, the search-term builder, the JSON
// readers, base64url bodies, the header list and header block, the bounded part walk and the received-time and size
// conversions. test/unit/protocols/mailrest-gmail.test.ts pins every function here with literal cases (the frozen copy
// of the old code it was first compared with was retired in S2). S2 adds the write side (the section at the end).
//
// CONNECTOR-SAFE (test/security/scan-lib.ts SAFE_PROTOCOLS: its value-import closure stays inside the base). Value imports:
// src/core/crypto (b64urlDecode, and from S2 b64urlEncode for draft bodies; a BASE_CORE module) and ./common (quoteTerm,
// dateToEpochSec; itself connector-safe). Every
// export is a function, a primitive or deep-frozen plain data (no RegExp, Map or Set: connector-exports.test.ts); the
// patterns and the listed-system set stay private to this module. No I/O, no state, nothing evaluated at module load beyond
// the constants below. Nothing here builds untrusted text: the connector returns raw strings and bytes, the presenter
// sanitizes them.
import { b64urlDecode, b64urlEncode } from '../../core/crypto';
import { dateToEpochSec, PROVIDER_HEADER_MAX, quoteTerm } from './common';

/** The mail roles a Gmail system label stands for (core/config MailboxRole; Gmail has none for archive). */
export type GmailRole = 'inbox' | 'sent' | 'drafts' | 'trash' | 'junk';
/** One label of the label list (id and name as Gmail sent them; type 'user' when Gmail sent none). */
export interface GmailLabel { readonly id: string; readonly name: string; readonly type: string }
/** One provider header, `str ?? ''` on both sides as today. */
export interface GmailHeader { readonly name: string; readonly value: string }
/** Gmail's flag mapping (label membership; Gmail has no answered flag). */
export interface GmailFlags { readonly seen: boolean; readonly flagged: boolean; readonly answered: false; readonly draft: boolean }
/** One attachment part of a format=full payload, as today's walkParts lists it. */
export interface GmailAttachmentPart { readonly filename: string | null; readonly mimeType: string; readonly sizeBytes: number; readonly inline: boolean }
/** walkParts: the first text/html and text/plain bodies (decoded bytes and their charset label) and the attachment parts. */
export interface GmailWalkResult {
  html: { data: Uint8Array; charset: string | undefined } | null;
  text: { data: Uint8Array; charset: string | undefined } | null;
  attachments: GmailAttachmentPart[];
}
/** The search fields that become Gmail query terms (the category's MailQuery carries exactly these names). */
export interface GmailTermsInput {
  readonly from?: string; readonly to?: string; readonly subject?: string; readonly text?: string;
  readonly since?: string; readonly before?: string; readonly unreadOnly?: boolean; readonly flaggedOnly?: boolean;
}

/** System labels for the bridge's roles. Gmail has no archive label: archived mail is in "All Mail" without INBOX. */
export const GMAIL_ROLE_LABELS: Readonly<Partial<Record<GmailRole, string>>> = Object.freeze({
  inbox: 'INBOX', sent: 'SENT', drafts: 'DRAFT', trash: 'TRASH', junk: 'SPAM',
});
/** The pseudo-folder for every message except Spam and Trash (Gmail's own "All Mail"). */
export const ALL_MAIL = 'All Mail';
/** The metadataHeaders of a per-hit read, in request order. */
export const META_HEADERS: readonly string[] = Object.freeze(['From', 'To', 'Cc', 'Subject', 'Date', 'Message-ID', 'Content-Type']);
/** Folder name in mail_get: the first of these labels the message has, else All Mail. */
export const LOCATION_ORDER: readonly string[] = Object.freeze(['INBOX', 'SENT', 'DRAFT', 'SPAM', 'TRASH']);
/**
 * The headers synthesizeAndParse (./common) keeps when it rebuilds a large message (its private SYNTH_HEADERS, restated;
 * test/unit/protocols/mailrest-gmail.test.ts and mailrest-common.test.ts tie the copies together: change all at once).
 */
export const REBUILT_HEADER_NAMES: readonly string[] = Object.freeze([
  'from', 'to', 'cc', 'bcc', 'reply-to', 'subject', 'date', 'message-id', 'in-reply-to', 'references',
  'list-unsubscribe', 'list-unsubscribe-post',
]);
/** synthesizeAndParse keeps at most this many of those headers. */
export const REBUILT_HEADERS_MAX = 200;
/** The label list's path (route `labels`). */
export const GMAIL_LABELS_PATH = '/gmail/v1/users/me/labels';

/** System labels shown as folders; the rest (UNREAD, CHAT, CATEGORY_*) are views, not places. */
const LISTED_SYSTEM: ReadonlySet<string> = new Set(['INBOX', 'SENT', 'DRAFT', 'SPAM', 'TRASH', 'STARRED', 'IMPORTANT']);
const LABEL_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const PAGE_TOKEN_RE = /^[A-Za-z0-9_-]{1,512}$/;
const GMAIL_ID_RE = /^[0-9a-f]{6,32}$/;

const enc = encodeURIComponent;

/** A JSON object (not null, not an array). */
export function isJsonObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** The string, or null. */
export function stringOrNull(v: unknown): string | null {
  return typeof v === 'string' ? v : null;
}

/** A system label listed as a folder (INBOX SENT DRAFT SPAM TRASH STARRED IMPORTANT). */
export function isListedSystem(id: string): boolean {
  return LISTED_SYSTEM.has(id);
}

/** A Gmail label id (/^[A-Za-z0-9_-]{1,128}$/): the gmail-mail container local, All Mail's `*` aside. */
export function isLabelId(v: unknown): v is string {
  return typeof v === 'string' && LABEL_ID_RE.test(v);
}

/** A Gmail page token (/^[A-Za-z0-9_-]{1,512}$/). */
export function isPageToken(v: unknown): v is string {
  return typeof v === 'string' && PAGE_TOKEN_RE.test(v);
}

/** A Gmail message id (/^[0-9a-f]{6,32}$/): the gmail-mail message local. */
export function isGmailId(v: unknown): v is string {
  return typeof v === 'string' && GMAIL_ID_RE.test(v);
}

/** The role a label id stands for (INBOX → inbox, SENT → sent, DRAFT → drafts, TRASH → trash, SPAM → junk), or null. */
export function roleOfLabel(id: string): GmailRole | null {
  for (const [role, label] of Object.entries(GMAIL_ROLE_LABELS)) if (label === id) return role as GmailRole;
  return null;
}

/** The system label of a role keyword (lower-case: inbox, sent, drafts, trash, junk), or null (archive included). Own
 *  properties only: today's plain lookup also answered the inherited `constructor` and `__proto__` (a function and an
 *  object, sent as a label id); those now read as no role. */
export function roleLabelOf(role: string): string | null {
  return Object.hasOwn(GMAIL_ROLE_LABELS, role) ? ((GMAIL_ROLE_LABELS as Readonly<Record<string, string>>)[role] ?? null) : null;
}

/** mail_get's folder: the first of LOCATION_ORDER among the labels, else All Mail. */
export function locationOf(labelIds: readonly string[]): string {
  return LOCATION_ORDER.find((l) => labelIds.includes(l)) ?? ALL_MAIL;
}

export function flagsOf(labelIds: readonly string[]): GmailFlags {
  return { seen: !labelIds.includes('UNREAD'), flagged: labelIds.includes('STARRED'), answered: false, draft: labelIds.includes('DRAFT') };
}

export function labelIdsOf(m: Record<string, unknown>): string[] {
  return Array.isArray(m.labelIds) ? m.labelIds.filter((x): x is string => typeof x === 'string') : [];
}

/** Gmail's internalDate (epoch ms, a string or a number) as an ISO timestamp, or null. A safe integer above 8.64e15 makes
 *  toISOString throw a RangeError, exactly as today's code did. */
export function internalIso(v: unknown): string | null {
  const n = Number(v);
  return Number.isSafeInteger(n) && n > 0 ? new Date(n).toISOString() : null;
}

/** internalIso where the throw becomes null: the per-hit received time of a search, which today's code computed only as
 *  the fallback of a missing Date header (so it threw only then). */
export function internalIsoOrNull(v: unknown): string | null {
  try {
    return internalIso(v);
  } catch {
    return null;
  }
}

export function sizeEstimate(v: unknown): number | null {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null;
}

/** Gmail sends base64url, sometimes padded. */
export function decodeGmailB64(s: unknown): Uint8Array | null {
  if (typeof s !== 'string') return null;
  try {
    return b64urlDecode(s.replace(/=+$/, ''));
  } catch {
    return null;
  }
}

export function headerList(payload: unknown): GmailHeader[] {
  if (!isJsonObject(payload) || !Array.isArray(payload.headers)) return [];
  return payload.headers.filter(isJsonObject).map((h) => ({ name: stringOrNull(h.name) ?? '', value: stringOrNull(h.value) ?? '' })).slice(0, 500);
}

/** The listing header block (CRLF-joined, values single-line) for parseHeaderFields. */
export function headerBlock(headers: readonly GmailHeader[]): Uint8Array {
  const lines = headers
    .filter((h) => /^[A-Za-z][A-Za-z0-9-]{0,40}$/.test(h.name))
    .map((h) => `${h.name}: ${h.value.replace(/[\r\n\u0000]+/g, ' ').slice(0, PROVIDER_HEADER_MAX)}`);
  return new TextEncoder().encode(lines.join('\r\n'));
}

/** format=full: the first text/html and text/plain body parts, and the attachment parts (bounded walk). */
export function walkParts(payload: unknown): GmailWalkResult {
  const out: GmailWalkResult = { html: null, text: null, attachments: [] };
  let visited = 0;
  const visit = (part: unknown, depth: number): void => {
    if (!isJsonObject(part) || depth > 20 || ++visited > 500) return;
    const mimeType = (stringOrNull(part.mimeType) ?? '').toLowerCase();
    const filename = stringOrNull(part.filename) ?? '';
    const body = isJsonObject(part.body) ? part.body : {};
    const headers = headerList(part);
    const ct = headers.find((h) => h.name.toLowerCase() === 'content-type')?.value ?? '';
    const charset = /charset\s*=\s*"?([A-Za-z0-9._:-]{1,40})"?/i.exec(ct)?.[1];
    const disposition = (headers.find((h) => h.name.toLowerCase() === 'content-disposition')?.value ?? '').toLowerCase();
    if (filename !== '' || typeof body.attachmentId === 'string') {
      out.attachments.push({ filename: filename === '' ? null : filename, mimeType, sizeBytes: typeof body.size === 'number' ? body.size : 0, inline: disposition.startsWith('inline') });
    } else if ((mimeType === 'text/html' || mimeType === 'text/plain') && typeof body.data === 'string') {
      const data = decodeGmailB64(body.data);
      const slot = mimeType === 'text/html' ? 'html' : 'text';
      if (data !== null && out[slot] === null) out[slot] = { data, charset };
    }
    if (Array.isArray(part.parts)) for (const p of part.parts) visit(p, depth + 1);
  };
  visit(payload, 0);
  return out;
}

/** The headers of a rebuilt message that synthesizeAndParse would keep: names in REBUILT_HEADER_NAMES (case-insensitive),
 *  the first REBUILT_HEADERS_MAX of those, in order and in the provider's spelling (synthesizeAndParse lowercases). */
export function keptRebuiltHeaders(headers: readonly GmailHeader[]): GmailHeader[] {
  return headers.filter((h) => typeof h.name === 'string' && typeof h.value === 'string' && REBUILT_HEADER_NAMES.includes(h.name.toLowerCase()))
    .slice(0, REBUILT_HEADERS_MAX);
}

/**
 * The vault's parseJsonObject (src/gateway/oauth/access.ts), restated: NON-fatal UTF-8 (invalid bytes become U+FFFD, a BOM
 * is stripped), then JSON.parse; anything that is not a non-array object, or a parse failure, is null (the caller's
 * gmail_malformed, or "nothing" at the absent sites). Never the kit's json(), which decodes fatally.
 */
export function parseGmailJson(bytes: Uint8Array): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(new TextDecoder('utf-8').decode(bytes));
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** The label list's labels: objects with a label id and a string name; type 'user' when Gmail sent none (today's labels). */
export function labelsOf(body: Record<string, unknown>): GmailLabel[] {
  const out: GmailLabel[] = [];
  for (const l of Array.isArray(body.labels) ? body.labels : []) {
    if (!isJsonObject(l) || typeof l.id !== 'string' || !LABEL_ID_RE.test(l.id) || typeof l.name !== 'string') continue;
    out.push({ id: l.id, name: l.name, type: stringOrNull(l.type) ?? 'user' });
  }
  return out;
}

/** A label's counts (messagesTotal, messagesUnread): each a non-negative integer, else null. */
export function labelCountsOf(b: Record<string, unknown>): { messages: number | null; unseen: number | null } {
  const n = (x: unknown): number | null => (typeof x === 'number' && Number.isInteger(x) && x >= 0 ? x : null);
  return { messages: n(b.messagesTotal), unseen: n(b.messagesUnread) };
}

/** One page's message ids: messages[] objects' string id matching the message-id pattern, the first `limit`. */
export function messageIdsOf(body: Record<string, unknown>, limit: number): string[] {
  return (Array.isArray(body.messages) ? body.messages : [])
    .map((m) => (isJsonObject(m) ? stringOrNull(m.id) : null))
    .filter((id): id is string => id !== null && GMAIL_ID_RE.test(id))
    .slice(0, limit);
}

/** The next page's token when it matches the page-token pattern, else null. */
export function nextPageTokenOf(body: Record<string, unknown>): string | null {
  const next = stringOrNull(body.nextPageToken);
  return next !== null && PAGE_TOKEN_RE.test(next) ? next : null;
}

/** One label with its counts (route `label`). */
export function labelPath(id: string): string {
  return `/gmail/v1/users/me/labels/${enc(id)}`;
}

/** Terms in today's order: from, to, subject (quoted), the free text (quoted), after/before (epoch seconds), is:unread,
 *  is:starred; each only when given (a text field only when non-blank after trimming, as searchArgs keeps it). */
export function gmailSearchTerms(q: GmailTermsInput): string[] {
  const terms: string[] = [];
  const given = (v: string | undefined): string | undefined => {
    const t = v?.trim();
    return t !== undefined && t.length > 0 ? t : undefined;
  };
  const from = given(q.from);
  const to = given(q.to);
  const subject = given(q.subject);
  const text = given(q.text);
  if (from !== undefined) terms.push(`from:${quoteTerm(from)}`);
  if (to !== undefined) terms.push(`to:${quoteTerm(to)}`);
  if (subject !== undefined) terms.push(`subject:${quoteTerm(subject)}`);
  if (text !== undefined) terms.push(quoteTerm(text));
  if (q.since !== undefined) terms.push(`after:${dateToEpochSec(q.since) - 1}`);
  if (q.before !== undefined) terms.push(`before:${dateToEpochSec(q.before)}`);
  if (q.unreadOnly === true) terms.push('is:unread');
  if (q.flaggedOnly === true) terms.push('is:starred');
  return terms;
}

/** One page of message ids (route `messages-list`): maxResults, then labelIds, q and pageToken when present, encoded. */
export function messagesListPath(limit: number, labelId: string | null, terms: readonly string[], pageToken: string | null): string {
  let path = `/gmail/v1/users/me/messages?maxResults=${limit}`;
  if (labelId !== null) path += `&labelIds=${enc(labelId)}`;
  if (terms.length > 0) path += `&q=${enc(terms.join(' '))}`;
  if (pageToken !== null) path += `&pageToken=${enc(pageToken)}`;
  return path;
}

/** One message's metadata with META_HEADERS (route `message`, the per-hit read of a search). */
export function metadataPath(gid: string): string {
  const q = META_HEADERS.map((h) => `metadataHeaders=${enc(h)}`).join('&');
  return `/gmail/v1/users/me/messages/${gid}?format=metadata&${q}`;
}

/** One message in a form without metadata headers: minimal (route `message`), raw or full (route `message-raw`). */
export function messagePath(gid: string, format: 'minimal' | 'raw' | 'full'): string {
  return `/gmail/v1/users/me/messages/${gid}?format=${format}`;
}

// ---------------------------------------------------------------------------------------------------------------------
// S2 writes: the paths and bodies of the connector's write routes (message-modify, message-trash, draft-create) and of
// the thread read (message-thread), with the closed label rules. Pure; the JSON bodies are exactly the CANONICAL form the
// write inspectors require (src/gateway/inspectors/rest-mail.ts: the text equals JSON.stringify of its own parse). The
// inspectors keep their own copy of the label rules (a unit test ties them), so a mistake here cannot widen what is sent.

/** The system labels a modify may add or remove (read state, star, Inbox: archive removes INBOX). */
export const GMAIL_MODIFY_SYSTEM_LABELS: readonly string[] = Object.freeze(['INBOX', 'UNREAD', 'STARRED']);
/** The labels never added or removed: Sent and Drafts (protected), and Trash, Spam, Chat and Important (trash is its own
 *  route; the others are not the gateway's to change). Every label outside GMAIL_MODIFY_SYSTEM_LABELS and the user
 *  labels is refused anyway; this list names the ones a reader looks for. */
export const GMAIL_NEVER_MODIFIED_LABELS: readonly string[] = Object.freeze(['SENT', 'DRAFT', 'TRASH', 'SPAM', 'CHAT', 'IMPORTANT']);
/** Most labels in one list of a modify. */
export const GMAIL_MODIFY_MAX_PER_LIST = 4;
/** The draft-create path (route `draft-create`). */
export const GMAIL_DRAFTS_PATH = '/gmail/v1/users/me/drafts';

/** A user label id as Gmail mints them (`Label_<digits>`). */
const USER_LABEL_RE = /^Label_[0-9]{1,20}$/;

/** A label a modify may add or remove: INBOX, UNREAD, STARRED or a user label. */
export function isModifiableLabel(id: unknown): id is string {
  return typeof id === 'string' && (GMAIL_MODIFY_SYSTEM_LABELS.includes(id) || USER_LABEL_RE.test(id));
}

/** One message's label change (route `message-modify`). */
export function modifyPath(gid: string): string {
  return `/gmail/v1/users/me/messages/${gid}/modify`;
}
/** One message to Trash (route `message-trash`; no body). */
export function trashPath(gid: string): string {
  return `/gmail/v1/users/me/messages/${gid}/trash`;
}
/** One message's minimal form for its threadId (route `message-thread`). */
export function threadPath(gid: string): string {
  return messagePath(gid, 'minimal');
}

/**
 * The modify body `{"addLabelIds":[…],"removeLabelIds":[…]}` (an empty list left out), or null when there is nothing to
 * change or the change breaks a label rule: a label that is not modifiable, more than GMAIL_MODIFY_MAX_PER_LIST in one
 * list, a label twice in one list, or one label in both lists.
 */
export function modifyBody(add: readonly string[], remove: readonly string[]): string | null {
  const ok = (list: readonly string[]): boolean => list.length <= GMAIL_MODIFY_MAX_PER_LIST
    && list.every((l, i) => isModifiableLabel(l) && list.indexOf(l) === i);
  if (!ok(add) || !ok(remove) || add.some((l) => remove.includes(l)) || add.length + remove.length === 0) return null;
  const out: { addLabelIds?: string[]; removeLabelIds?: string[] } = {};
  if (add.length > 0) out.addLabelIds = [...add];
  if (remove.length > 0) out.removeLabelIds = [...remove];
  return JSON.stringify(out);
}

/** The drafts.create body `{"message":{"raw":"<unpadded base64url>","threadId":"<id>"}}` (threadId only when given). */
export function draftBody(bytes: Uint8Array, threadId: string | null): string {
  const raw = b64urlEncode(bytes);
  return JSON.stringify(threadId === null ? { message: { raw } } : { message: { raw, threadId } });
}

/** The threadId of a message answer (format=minimal) when it is a Gmail id, else null. */
export function threadIdOf(body: Record<string, unknown> | null): string | null {
  if (body === null) return null;
  const t = body.threadId;
  return typeof t === 'string' && GMAIL_ID_RE.test(t) ? t : null;
}

/** The message id of a drafts.create answer (`{id, message: {id}}`), the draft's local, when it is a Gmail id, else null. */
export function draftMessageIdOf(body: Record<string, unknown> | null): string | null {
  if (body === null || !isJsonObject(body.message)) return null;
  const id = body.message.id;
  return typeof id === 'string' && GMAIL_ID_RE.test(id) ? id : null;
}
