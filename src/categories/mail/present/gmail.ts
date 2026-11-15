// The Gmail mail presenter: pure functions from the mail model's validated data (src/categories/mail/dto.ts, as the
// checked gmail-mail connector returns it) to the mail tools' EXISTING output types (src/core/services.ts), built by the
// SAME functions today's Gmail mail service (src/linked/gmail.ts) applies to the same values, so nothing a linked read
// returns changes by a byte. CATEGORY code: with present/graph.ts it is the one place linked mail reads build untrusted
// text (SEC-111; here only through today's parseHeaderFields, plainSnippet, parseMessage, synthesizeAndParse and
// extractAttachment; the connector returns raw strings and bytes only).
//
// What each output field is made of, and where today's code makes it (src/linked/gmail.ts):
//  - a message id: encodeGmailMessageId of the message's local id, which IS the Gmail id (`mg1.` + hex);
//  - a folder listing (listFolders): `{name, role, messages, unseen}` per label, then All Mail, in the listing's order;
//  - a search envelope (envelopeOf): parseHeaderFields over the header block the connector built from the metadata
//    headers (today's headerBlock), the date of the Date header or else the received time, addresses capped at
//    LIST_ADDRESSES_MAX, the snippet HTML-unescaped then through plainSnippet, sizeBytes 0 for an unknown size,
//    hasAttachments true for a multipart/mixed payload else null; the folder is the resolved folder's name;
//  - the next cursor: encodeCursor({k:'gmail', q, f, t}) in that key order, `f` the resolved container's local (today's
//    `labelId ?? '*'`) and `t` Gmail's nextPageToken;
//  - a message (get): the raw form through parseMessage with `bytes.length` for the parse and `providerSize ??
//    bytes.length` for the output; the rebuilt form through synthesizeAndParse over the format=full fields, output size
//    `providerSize ?? 0`; the folder is the location label (or All Mail) as the connector named it;
//  - an attachment: extractAttachment over the bytes with the size the connector passed (`bytes.length`).
// A value the connector could not have produced from today's requests is refused as a bare internal error.
// Every object literal lists its keys in today's order: the rendered JSON follows insertion order.
import type { MailboxRole } from '../../../core/config';
import { BridgeError } from '../../../core/errors';
import { encodeCursor, encodeGmailMessageId } from '../../../core/ids';
import type { AttachmentContent, MailEnvelope, MailFlags, MailFolder, MailMessage, Page } from '../../../core/services';
import {
  capAddresses, LIST_ADDRESSES_MAX, messageFromParsed, plainSnippet, synthesizeAndParse, unescapeHtmlText, type SearchArgs,
} from '../../../protocols/mailrest/common';
import { extractAttachment, isFullParse, parseHeaderFields, parseMessage } from '../../../protocols/mime/parse';
import {
  MAIL_FOLDER_ROLES, type MailContainerDto, type MailContainerListDto, type MailEnvelopeDto, type MailFetchedDto, type MailFlagsDto,
  type MailLinkedFetchedDto, type MailSearchPageDto,
} from '../dto';

/** Today's All Mail pseudo-folder: its container local (today's cursor `f` for no label) and kind. */
const ALL_MAIL_LOCAL = '*';
/** Today's page token (src/linked/gmail.ts PAGE_TOKEN_RE): what a Gmail cursor's `t` can be. */
const PAGE_TOKEN_RE = /^[A-Za-z0-9_-]{1,512}$/;

type AttachmentFetched = Extract<MailFetchedDto, { mode: 'attachment' }>;
type BlockEnvelope = Extract<MailEnvelopeDto, { headerBlock: unknown }>;

const internal = (): never => { throw new BridgeError('internal'); };

/** The four flags as MailFlags (today's flagsOf key order). Gmail always reports all four: a null one is not Gmail's. */
function flagsOf(f: MailFlagsDto): MailFlags {
  if (f.seen === null || f.flagged === null || f.answered === null || f.draft === null) return internal();
  return { seen: f.seen, flagged: f.flagged, answered: f.answered, draft: f.draft };
}

/** A container's role as a MailboxRole (today's role map only holds five of the six). */
function folderRoleOf(role: string | null): MailboxRole | null {
  if (role === null) return null;
  for (const r of MAIL_FOLDER_ROLES) if (r === role) return r;
  return internal();
}

/** mail_list_folders' output (today's listFolders result): one folder per label, in the listing's order, and All Mail,
 *  which today always appends last (the connector lists it last). */
export function presentGmailFolders(list: MailContainerListDto): MailFolder[] {
  const last = list[list.length - 1];
  if (last === undefined || last.local !== ALL_MAIL_LOCAL || last.kind !== 'virtual') return internal();
  return list.map((c): MailFolder => ({ name: c.fullName, role: folderRoleOf(c.role), messages: c.messages, unseen: c.unseen }));
}

function blockEnvelope(e: MailEnvelopeDto): BlockEnvelope & { headerBlock: Uint8Array } {
  // Gmail's envelope is the header block of its metadata headers (possibly empty, never absent).
  if (!('headerBlock' in e) || e.headerBlock === null) return internal();
  return e as BlockEnvelope & { headerBlock: Uint8Array };
}

/** Today's envelopeOf after the metadata read; `folder` is the resolved folder's name. */
async function envelopeOf(env: MailEnvelopeDto, folder: string, withSnippet: boolean): Promise<MailEnvelope> {
  const e = blockEnvelope(env);
  if (e.snippet !== null && e.snippet.kind !== 'text') return internal();
  // Today: true for a multipart/mixed payload, else null; never false.
  if (e.hasAttachments === false) return internal();
  const h = await parseHeaderFields(e.headerBlock);
  return {
    id: encodeGmailMessageId(e.local),
    folder,
    date: h.date ?? e.receivedAt,
    from: capAddresses(h.from, LIST_ADDRESSES_MAX), to: capAddresses(h.to, LIST_ADDRESSES_MAX), cc: capAddresses(h.cc, LIST_ADDRESSES_MAX),
    subject: h.subject,
    snippet: withSnippet && e.snippet !== null ? plainSnippet(unescapeHtmlText(e.snippet.text)) : null,
    flags: flagsOf(e.flags),
    sizeBytes: e.sizeBytes ?? 0,
    hasAttachments: e.hasAttachments,
  };
}

/** Today's nextCursor: encodeCursor({k:'gmail', q, f: ref, t}) or null. */
function nextCursorOf(next: MailSearchPageDto['next'], container: MailContainerDto, qh: string): string | null {
  if (next === null) return null;
  if ('uv' in next) return internal();
  if (next.f !== container.local || !PAGE_TOKEN_RE.test(next.t)) return internal();
  return encodeCursor({ k: 'gmail', q: qh, f: next.f, t: next.t });
}

/** mail_search's page (today's search after the listing): the envelopes in the connector's order (today's id order,
 *  hits that vanished already left out), then the cursor. */
export async function presentGmailPage(page: MailSearchPageDto, container: MailContainerDto, qh: string, a: SearchArgs): Promise<Page<MailEnvelope>> {
  const items: MailEnvelope[] = [];
  for (const m of page.items) items.push(await envelopeOf(m, container.fullName, a.includeSnippets));
  return { items, nextCursor: nextCursorOf(page.next, container, qh) };
}

/** mail_get's result (today's get after the minimal read): the raw form parsed as iCloud mail, or the rebuilt form. */
export async function presentGmailMessage(f: MailLinkedFetchedDto, gid: string, maxChars: number): Promise<MailMessage> {
  const s = f.summary;
  // Gmail's folder is always named: the location label, else All Mail.
  if (s.containerName === null) return internal();
  const common = { id: encodeGmailMessageId(gid), folder: s.containerName, dateFallback: s.receivedAt, flags: flagsOf(s.flags) };
  if (f.form === 'raw') {
    // Today keeps a decoded raw message only when it is within the full-parse bound. The parse measures the bytes
    // themselves, whatever Gmail's size estimate says; the output shows the estimate.
    if (!isFullParse(f.bytes.byteLength)) return internal();
    return messageFromParsed(await parseMessage(f.bytes, { sizeBytes: f.bytes.byteLength, maxChars }), {
      ...common, sizeBytes: f.providerSize ?? f.bytes.byteLength,
    });
  }
  const r = f.rebuilt;
  // Gmail's rebuilt form is its own header list; there is no structured fallback.
  if (!r.transportHeaders || r.structured !== null) return internal();
  const p = await synthesizeAndParse({
    headers: r.headers.map((h) => ({ name: h.name, value: h.value })),
    body: r.body === null ? null : { kind: r.body.kind, content: r.body.content },
    attachments: r.attachments.map((x) => ({ filename: x.filename, mimeType: x.mimeType, sizeBytes: x.sizeBytes, inline: x.inline })),
    maxChars,
  });
  return messageFromParsed(p, { ...common, sizeBytes: f.providerSize ?? 0 });
}

/** mail_get_attachment's result: today's extractAttachment over the decoded raw message, with the size today passes. */
export async function presentGmailAttachment(f: AttachmentFetched, index: number, maxChars: number): Promise<AttachmentContent> {
  return extractAttachment(f.bytes, index, { sizeBytes: f.sizeBytes, maxChars });
}
