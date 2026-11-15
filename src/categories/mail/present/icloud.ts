// The iCloud mail presenter (D4c-mail plan §1.2, §2.1 rule 2, §2.5): pure functions from the mail model's validated data
// (src/categories/mail/dto.ts, as the checked connector returns it) to the mail tools' EXISTING output types
// (src/core/services.ts), built by the SAME functions the old mail service used on the same values, so nothing a mail read
// returns changes by a byte. CATEGORY code: it is
// the one place the mail reads build untrusted text (SEC-111; a connector returns raw strings and bytes only).
//
// What each output field is made of, and where the old service made it (src/mail/service.ts at commit 20dd784, whose
// envelopeOf, capAddresses and the result literals of `get` moved here unchanged; that version is kept as the test oracle
// test/oracle/mail-service-head.ts):
//  - a message id: `m1.` followed by the message's local id. The IMAP connector forms the local id with packMessageLocal
//    (src/protocols/imap/local-id.ts) from the examined mailbox's name, its UIDVALIDITY and the UID, which is exactly the
//    payload encodeMessageId produced. A local id that is not such a payload is refused as `internal`, as encodeMessageId
//    refused a value it could not encode;
//  - a search envelope (the old service's envelopeOf): parseHeaderFields over the raw header block (never decoded a second time),
//    snippetFromPartial over the snippet bytes, the date of the Date header or else the received time, addresses capped
//    per field, sizeBytes 0 when the server gave no size, hasAttachments from the header block only;
//  - the flags: the connector reads FLAGS with the IMAP client's toMailFlags (the model carries its four booleans), so they
//    are copied as they are, in toMailFlags' key order. A null flag is not something the IMAP connectors produce: refused;
//  - a message (the old service's `get`): parseMessage over the fetched bytes with the size the connector chose them by;
//  - an attachment: extractAttachment over the fetched bytes, as in the old service;
//  - a search cursor: encodeCursor({k:'mail', q, f, uv, u}), in that key order, from the position the connector returned.
// Every object literal below lists its keys in the old service's order: the rendered JSON follows insertion order.
import type { MailboxRole } from '../../../core/config';
import { BridgeError } from '../../../core/errors';
import { encodeCursor, type MessageId } from '../../../core/ids';
import { LIMITS } from '../../../core/limits';
import type { AttachmentContent, EmailAddress, MailEnvelope, MailFlags, MailFolder, MailMessage, Page } from '../../../core/services';
import { untrusted } from '../../../gateway/category-kit';
import { unpackMessageLocal } from '../../../protocols/imap/local-id';
import { extractAttachment, parseHeaderFields, parseMessage, snippetFromPartial } from '../../../protocols/mime/parse';
import {
  MAIL_FOLDER_ROLES, type MailContainerListDto, type MailEnvelopeDto, type MailFetchedDto, type MailFlagsDto, type MailPositionDto,
  type MailSearchPageDto,
} from '../dto';

/** Addresses returned per field: search listings and mail_get (the old service's LIST_ADDRESSES_MAX, GET_ADDRESSES_MAX;
 *  a unit test ties the two places together through the test oracle). */
export const LIST_ADDRESSES_MAX = 20;
export const GET_ADDRESSES_MAX = 50;
/** mail_get_attachment accepts indexes 0-99, so at most 100 attachments are listed (the old
 *  service's ATTACHMENTS_LISTED_MAX). */
export const ATTACHMENTS_LISTED_MAX = 100;

/** The legacy prefix of an iCloud message id (src/core/ids.ts MessageId). */
const LEGACY_MESSAGE_PREFIX = 'm1.';

type GetFetched = Extract<MailFetchedDto, { mode: 'get' }>;
type AttachmentFetched = Extract<MailFetchedDto, { mode: 'attachment' }>;
type BlockEnvelope = Extract<MailEnvelopeDto, { headerBlock: unknown }>;

/** The old service's capAddresses, unchanged. */
function capAddresses(list: readonly EmailAddress[], max: number): EmailAddress[] {
  return list.slice(0, max).map((a) => ({ name: a.name, address: a.address }));
}

/** The legacy message id of a message local id: `m1.` + local. A local id that is not a tool id's payload → internal (the
 *  error encodeMessageId raised for a value it could not encode). */
export function legacyMessageId(local: string): MessageId {
  if (unpackMessageLocal(local) === null) throw new BridgeError('internal');
  return `${LEGACY_MESSAGE_PREFIX}${local}`;
}

/** The four flags as MailFlags (toMailFlags' key order). A null flag (a provider that cannot report it) is not
 *  something the IMAP connectors produce: internal. */
function flagsOf(f: MailFlagsDto): MailFlags {
  if (f.seen === null || f.flagged === null || f.answered === null || f.draft === null) throw new BridgeError('internal');
  return { seen: f.seen, flagged: f.flagged, answered: f.answered, draft: f.draft };
}

/** A container's role as a MailboxRole (roleOf only ever answers one of those six). */
function folderRoleOf(role: string | null): MailboxRole | null {
  if (role === null) return null;
  for (const r of MAIL_FOLDER_ROLES) if (r === role) return r;
  throw new BridgeError('internal');
}

/** mail_list_folders' output (the old service's loop body `out.push({ name: e.name, role: roleOf(…), messages, unseen })`): one
 *  folder per container, in the listing's order. */
export function presentFolders(list: MailContainerListDto): MailFolder[] {
  return list.map((c): MailFolder => ({ name: c.fullName, role: folderRoleOf(c.role), messages: c.messages, unseen: c.unseen }));
}

function blockEnvelope(e: MailEnvelopeDto): BlockEnvelope {
  // The decoded form (a provider that decodes headers itself) is not an IMAP envelope.
  if (!('headerBlock' in e)) throw new BridgeError('internal');
  return e;
}

/** The old service's envelopeOf, over the model's envelope: the header block parsed once, the snippet only when it was
 *  asked for. */
export async function presentEnvelope(env: MailEnvelopeDto, withSnippet: boolean): Promise<MailEnvelope> {
  const e = blockEnvelope(env);
  const h = e.headerBlock !== null ? await parseHeaderFields(e.headerBlock) : null;
  return {
    id: legacyMessageId(e.local),
    folder: e.containerName,
    date: h?.date ?? e.receivedAt,
    from: capAddresses(h?.from ?? [], LIST_ADDRESSES_MAX),
    to: capAddresses(h?.to ?? [], LIST_ADDRESSES_MAX),
    cc: capAddresses(h?.cc ?? [], LIST_ADDRESSES_MAX),
    subject: h?.subject ?? untrusted('', 0),
    snippet: withSnippet && e.snippet !== null ? await snippetOf(e.snippet) : null,
    flags: flagsOf(e.flags),
    sizeBytes: e.sizeBytes ?? 0,
    hasAttachments: h?.hasAttachments ?? null,
  };
}

async function snippetOf(s: NonNullable<MailEnvelopeDto['snippet']>): Promise<MailEnvelope['snippet']> {
  // A provider's own preview text is not an IMAP snippet.
  if (s.kind !== 'mime') throw new BridgeError('internal');
  return snippetFromPartial(s.bytes, LIMITS.snippetChars);
}

/** The next-page cursor of mail_search (the old service: encodeCursor({ k: 'mail', q, f: sel.name, uv: sel.uidValidity,
 *  u: last })), or null when the connector reports no further page. */
export function presentNextCursor(next: MailPositionDto | null, queryHash: string): string | null {
  if (next === null) return null;
  // A linked provider's page token is not an IMAP position.
  if (!('uv' in next)) throw new BridgeError('internal');
  return encodeCursor({ k: 'mail', q: queryHash, f: next.f, uv: next.uv, u: next.u });
}

/** mail_search's page: the envelopes in the connector's order (one at a time, as in the old service), then the cursor. */
export async function presentSearchPage(page: MailSearchPageDto, queryHash: string, includeSnippets: boolean): Promise<Page<MailEnvelope>> {
  const items: MailEnvelope[] = [];
  for (const m of page.items) items.push(await presentEnvelope(m, includeSnippets));
  const nextCursor = presentNextCursor(page.next, queryHash);
  return { items, nextCursor };
}

/** mail_get's result (the old service's `get` after the body fetch): parseMessage over the bytes with the size they were
 *  chosen by. parseMessage itself knows a partially fetched message (over 4 MiB: only its start is cut, no tail) from
 *  that size, so nothing more is passed. `unsubscribe` is appended as the LAST key, and only when the
 *  parse found usable List-Unsubscribe addresses: a message without them has no `unsubscribe` key; its body follows
 *  the body rules, like every other message's. */
export async function presentMessage(f: GetFetched, maxChars: number): Promise<MailMessage> {
  const m = f.envelope;
  const p = await parseMessage(f.bytes, { sizeBytes: f.sizeBytes, maxChars });
  const attachments = p.attachments.slice(0, ATTACHMENTS_LISTED_MAX);
  return {
    id: legacyMessageId(m.local),
    folder: m.containerName,
    date: p.date ?? m.receivedAt,
    from: capAddresses(p.from, GET_ADDRESSES_MAX),
    to: capAddresses(p.to, GET_ADDRESSES_MAX),
    cc: capAddresses(p.cc, GET_ADDRESSES_MAX),
    subject: p.subject,
    snippet: null,
    flags: flagsOf(m.flags),
    sizeBytes: f.sizeBytes,
    hasAttachments: p.attachmentsComplete ? p.attachments.length > 0 : p.attachments.length > 0 ? true : null,
    replyTo: capAddresses(p.replyTo, GET_ADDRESSES_MAX),
    bcc: capAddresses(p.bcc, GET_ADDRESSES_MAX),
    messageIdHeader: p.messageIdHeader,
    inReplyTo: p.inReplyTo,
    body: p.body,
    bodySource: p.bodySource,
    attachments,
    attachmentsComplete: p.attachmentsComplete && p.attachments.length <= ATTACHMENTS_LISTED_MAX,
    ...(p.unsubscribe !== undefined ? { unsubscribe: p.unsubscribe } : {}),
  };
}

/** mail_get_attachment's result: the old service's extractAttachment over the fetched bytes. */
export async function presentAttachment(f: AttachmentFetched, index: number, maxChars: number): Promise<AttachmentContent> {
  return extractAttachment(f.bytes, index, { sizeBytes: f.sizeBytes, maxChars });
}
