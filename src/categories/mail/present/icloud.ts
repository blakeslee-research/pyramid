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
  MAIL_FOLDER_ROLES, type MailContainerDto, type MailContainerListDto, type MailEnvelopeDto, type MailFetchedDto, type MailFlagsDto,
  type MailPositionDto, type MailSearchPageDto,
} from '../dto';

/**
 * D6b (stage 2): a mail_list_folders item as the tool layer asks the entries for it (`listFolders({ containers: true })`): the
 * container DTO's own facts. `id` is the container's id in its LEGACY form (iCloud: the mailbox name, Graph/Gmail: the
 * container's local id), which the tool layer encodes as `f2.<account>.…` (src/gateway/ids.ts). A subtype of today's MailFolder
 * (extra keys only), so the entries keep their types. Without that option every entry answers today's `{ name, role, messages,
 * unseen }`, byte for byte.
 */
export interface MailFolderOut extends MailFolder { id: string; path: string[]; kind: 'folder' | 'label' | 'virtual' }
/**
 * D6b (stage 2): a search envelope with the server's received time (the DTO's `receivedAt`; null when the server gave none). Only a
 * search the tool layer asked for (it passes its classified folder reference) carries it; every other call answers today's envelope.
 */
export type MailEnvelopeOut = MailEnvelope & { received?: string | null };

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

/**
 * mail_list_folders' output, D6b stage 2 (was the old service's `{ name, role, messages, unseen }`): one item per container, in the
 * listing's order, from the container DTO: `{ id, name, path, kind, role, messages, unseen }`. `name` is the provider's full name
 * exactly as before (the exact name `mail_search.folder` accepts), `path` its segments, `kind` the DTO's, `id` what `idOf` says (legacy
 * form, see MailFolderOut). Shared by the three mail accounts' listings.
 */
export function presentContainerList(list: MailContainerListDto, idOf: (c: MailContainerDto) => string): MailFolderOut[] {
  return list.map((c): MailFolderOut => ({
    id: idOf(c), name: c.fullName, path: [...c.path], kind: c.kind, role: folderRoleOf(c.role), messages: c.messages, unseen: c.unseen,
  }));
}

/**
 * mail_list_folders' output. `containers` false (every caller but the tool layer): today's `{ name, role, messages, unseen }`, built
 * as the old service built it. True (D6b stage 2): the container facts, where a container's legacy id is its mailbox name
 * (`f2.icloud.<b64url(packMailboxLocal(name))>` at the boundary).
 */
export function presentFolders(list: MailContainerListDto, containers = false): MailFolderOut[] | MailFolder[] {
  if (containers) return presentContainerList(list, (c) => c.fullName);
  return list.map((c): MailFolder => ({ name: c.fullName, role: folderRoleOf(c.role), messages: c.messages, unseen: c.unseen }));
}

function blockEnvelope(e: MailEnvelopeDto): BlockEnvelope {
  // The decoded form (a provider that decodes headers itself) is not an IMAP envelope.
  if (!('headerBlock' in e)) throw new BridgeError('internal');
  return e;
}

/** The old service's envelopeOf, over the model's envelope: the header block parsed once, the snippet only when it was
 *  asked for. */
export async function presentEnvelope(env: MailEnvelopeDto, withSnippet: boolean, withReceived = false): Promise<MailEnvelopeOut> {
  const e = blockEnvelope(env);
  const h = e.headerBlock !== null ? await parseHeaderFields(e.headerBlock) : null;
  return {
    id: legacyMessageId(e.local),
    folder: e.containerName,
    date: h?.date ?? e.receivedAt,
    // D6b stage 2, only for the tool layer's search: the server's received time (INTERNALDATE), the merge key of a multi-account search.
    ...(withReceived ? { received: e.receivedAt } : {}),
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
export async function presentSearchPage(page: MailSearchPageDto, queryHash: string, includeSnippets: boolean, withReceived = false): Promise<Page<MailEnvelopeOut>> {
  const items: MailEnvelopeOut[] = [];
  for (const m of page.items) items.push(await presentEnvelope(m, includeSnippets, withReceived));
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

/**
 * D6b stage 2, the linked accounts' search envelopes (Graph, Gmail): today's envelope with the server's received time added and
 * what the provider cannot tell said as null instead of invented (D§9.9): `answered` is null (neither provider's mapping knows
 * it; the connector's `false` was a placeholder) and `sizeBytes` is the provider's size or null (it was 0). `dtos` are the
 * connector's items that `page` was built from, in the same order (both linked presenters build one envelope per item).
 * Keys in the iCloud envelope's order. The result is typed as today's page: the entries keep today's types until stage 3 moves
 * them (the tool layer reads these two fields through its own wider type).
 */
export function withLinkedFacts(page: Page<MailEnvelope>, dtos: readonly Pick<MailEnvelopeDto, 'receivedAt' | 'sizeBytes'>[]): Page<MailEnvelope> {
  if (page.items.length !== dtos.length) throw new BridgeError('internal');
  const items = page.items.map((e, i) => {
    const d = dtos[i]!;
    return {
      id: e.id, folder: e.folder, date: e.date, received: d.receivedAt, from: e.from, to: e.to, cc: e.cc, subject: e.subject, snippet: e.snippet,
      flags: { seen: e.flags.seen, flagged: e.flags.flagged, answered: null, draft: e.flags.draft },
      sizeBytes: d.sizeBytes, hasAttachments: e.hasAttachments,
    };
  });
  return { items: items as unknown as MailEnvelope[], nextCursor: page.nextCursor };
}
