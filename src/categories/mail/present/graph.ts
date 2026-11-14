// The Microsoft 365 (Graph) mail presenter: pure functions from the mail model's validated data (src/categories/mail/dto.ts,
// as the checked graph-mail connector returns it) to the mail tools' EXISTING output types (src/core/services.ts), built
// by the SAME functions today's Graph mail service (src/linked/graph.ts) applies to the same values, so nothing a linked
// read returns changes by a byte. CATEGORY code: with present/gmail.ts it is the one place linked mail reads build
// untrusted text (SEC-111; the connector returns raw strings and bytes only).
//
// What each output field is made of, and where today's code makes it (src/linked/graph.ts):
//  - a message id: encodeM365MessageId of the message's local id, which IS the Graph id (`mo1.` + b64url). A Graph id of
//    1 to 5 characters cannot be encoded: bare internal, as today (the connector refuses such an id in a search at the
//    point today's envelopeOf did, before the client filter, so a short id fails the whole search as today);
//  - a folder listing (listFolders): `{name: path, role, messages, unseen}` per container, in the listing's order;
//  - a search envelope (envelopeOf): structuredAddress over the provider's decoded name and address, invalid ones dropped,
//    to/cc capped at LIST_ADDRESSES_MAX; the subject through sanitizeHeaderValue and untrusted(…, HEADER_VALUE_MAX); the
//    snippet through plainSnippet; sizeBytes 0 for an unknown size; the folder is the resolved folder's name;
//  - the next cursor: encodeCursor({k:'graph', q, f, t}) in that key order, `f` the resolved container's local
//    (today's folder.ref) and `t` the page token (today's pageTokenOf);
//  - a message (get): the raw form through parseMessage with `providerSize ?? bytes.length` for both the parse and the
//    output; the rebuilt form through synthesizeAndParse over the structured fields (with today's "no transport headers"
//    fallback, built here), output size `providerSize ?? 0`; the folder `sanitizeHeaderValue(name).slice(0, 200)`, or
//    'Unknown folder';
//  - an attachment: extractAttachment over the bytes with the size the connector passed (`providerSize ?? bytes.length`).
// A value the connector could not have produced from today's requests (the wrong envelope or position form, a null flag,
// a role outside the six, a raw message over the full-parse bound, ...) is refused as a bare internal error.
// Every object literal lists its keys in today's order: the rendered JSON follows insertion order.
import type { MailboxRole } from '../../../core/config';
import { BridgeError } from '../../../core/errors';
import { encodeCursor, encodeM365MessageId } from '../../../core/ids';
import type { AttachmentContent, EmailAddress, MailEnvelope, MailFlags, MailFolder, MailMessage, Page } from '../../../core/services';
import { untrusted } from '../../../gateway/category-kit';
import {
  capAddresses, LIST_ADDRESSES_MAX, messageFromParsed, plainSnippet, structuredAddress, synthesizeAndParse, type SearchArgs,
} from '../../../protocols/mailrest/common';
import { HEADER_VALUE_MAX, sanitizeHeaderValue } from '../../../protocols/mime/headers';
import { extractAttachment, isFullParse, parseMessage } from '../../../protocols/mime/parse';
import {
  MAIL_FOLDER_ROLES, type MailContainerDto, type MailContainerListDto, type MailEnvelopeDto, type MailFetchedDto, type MailFlagsDto,
  type MailLinkedFetchedDto, type MailLinkedSummaryDto, type MailSearchPageDto,
} from '../dto';

/** Today's folder name of a message whose parent folder is unknown (src/linked/graph.ts messageMeta). */
const UNKNOWN_FOLDER = 'Unknown folder';
/** Today's cap on a message's folder name, after sanitizeHeaderValue (src/linked/graph.ts messageMeta). */
const FOLDER_NAME_MAX = 200;
/** Today's cap on each rebuilt address header of a message without transport headers (src/linked/graph.ts get). */
const FALLBACK_ADDRESSES_MAX = 200;
/** Today's page tokens (src/linked/graph.ts SKIPTOKEN_RE, SKIP_RE): what pageTokenOf can return. */
const SKIPTOKEN_RE = /^st:[A-Za-z0-9._~%+/=!*'(),-]{1,4000}$/;
const SKIP_RE = /^sk:[1-9]\d{0,5}$/;

type AttachmentFetched = Extract<MailFetchedDto, { mode: 'attachment' }>;
type DecodedEnvelope = Extract<MailEnvelopeDto, { headersDecoded: true }>;
type AddressDto = { readonly name: string | null; readonly address: string };

const internal = (): never => { throw new BridgeError('internal'); };

/** The four flags as MailFlags (today's flagsOf key order). Graph always reports all four: a null one is not Graph's. */
function flagsOf(f: MailFlagsDto): MailFlags {
  if (f.seen === null || f.flagged === null || f.answered === null || f.draft === null) return internal();
  return { seen: f.seen, flagged: f.flagged, answered: f.answered, draft: f.draft };
}

/** A container's role as a MailboxRole (today's role map only holds the six). */
function folderRoleOf(role: string | null): MailboxRole | null {
  if (role === null) return null;
  for (const r of MAIL_FOLDER_ROLES) if (r === role) return r;
  return internal();
}

/** Today's recipient(): structuredAddress of the provider's name and address (null for an invalid address). */
function addressOf(a: AddressDto): EmailAddress | null {
  return structuredAddress(a.name, a.address);
}

/** Today's recipients(v, max): every valid address, in order, capped. */
function addressesOf(list: readonly AddressDto[], max: number): EmailAddress[] {
  return capAddresses(list.map(addressOf).filter((a): a is EmailAddress => a !== null), max);
}

/** Today's `from`: Graph's single `from` recipient. The connector passes zero or one entry. */
function fromOf(list: readonly AddressDto[]): EmailAddress | null {
  if (list.length > 1) return internal();
  return list.length === 0 ? null : addressOf(list[0]!);
}

/** mail_list_folders' output (today's listFolders result): one folder per container, in the listing's order. */
export function presentGraphFolders(list: MailContainerListDto): MailFolder[] {
  return list.map((c): MailFolder => ({ name: c.fullName, role: folderRoleOf(c.role), messages: c.messages, unseen: c.unseen }));
}

function decodedEnvelope(e: MailEnvelopeDto): DecodedEnvelope {
  // Graph's addresses and subject are decoded by the provider; a header block is not Graph's form.
  if (!('headersDecoded' in e)) return internal();
  return e;
}

/** Today's envelopeOf over the model's envelope; `folder` is the resolved folder's name. */
function envelopeOf(env: MailEnvelopeDto, folder: string, withSnippet: boolean): MailEnvelope {
  const e = decodedEnvelope(env);
  if (e.snippet !== null && e.snippet.kind !== 'text') return internal();
  const from = fromOf(e.addresses.from);
  return {
    id: encodeM365MessageId(e.local),
    folder,
    date: e.receivedAt,
    from: from === null ? [] : [from],
    to: addressesOf(e.addresses.to, LIST_ADDRESSES_MAX),
    cc: addressesOf(e.addresses.cc, LIST_ADDRESSES_MAX),
    subject: untrusted(sanitizeHeaderValue(e.subject ?? ''), HEADER_VALUE_MAX),
    snippet: withSnippet && e.snippet !== null ? plainSnippet(e.snippet.text) : null,
    flags: flagsOf(e.flags),
    sizeBytes: e.sizeBytes ?? 0,
    hasAttachments: e.hasAttachments,
  };
}

/** Today's nextCursor: encodeCursor({k:'graph', q, f: folder.ref, t}) or null. */
function nextCursorOf(next: MailSearchPageDto['next'], container: MailContainerDto, qh: string): string | null {
  if (next === null) return null;
  if ('uv' in next) return internal();
  if (next.f !== container.local || !(SKIPTOKEN_RE.test(next.t) || SKIP_RE.test(next.t))) return internal();
  return encodeCursor({ k: 'graph', q: qh, f: next.f, t: next.t });
}

/** mail_search's page (today's search after the listing request): the envelopes in the connector's order (the client
 *  filter and the limit already applied by the connector, as today's loop did), then the cursor. */
export function presentGraphPage(page: MailSearchPageDto, container: MailContainerDto, qh: string, a: SearchArgs): Page<MailEnvelope> {
  const items: MailEnvelope[] = [];
  for (const m of page.items) items.push(envelopeOf(m, container.fullName, a.includeSnippets));
  return { items, nextCursor: nextCursorOf(page.next, container, qh) };
}

/** Today's `common` minus the size: the id, the folder (messageMeta), the date fallback and the flags. */
function commonOf(s: MailLinkedSummaryDto, gid: string): { id: string; folder: string; dateFallback: string | null; flags: MailFlags } {
  const folder = s.containerName === null ? UNKNOWN_FOLDER : sanitizeHeaderValue(s.containerName).slice(0, FOLDER_NAME_MAX) || UNKNOWN_FOLDER;
  return { id: encodeM365MessageId(gid), folder, dateFallback: s.receivedAt, flags: flagsOf(s.flags) };
}

/** Today's fallback header value of an address list: `"name" <address>` (quotes and backslashes removed) or the address. */
function addr(list: readonly EmailAddress[]): string {
  return list.map((x) => (x.name === null ? x.address : `"${x.name.replace(/["\\]/g, '')}" <${x.address}>`)).join(', ');
}

type Rebuilt = Extract<MailLinkedFetchedDto, { form: 'rebuilt' }>['rebuilt'];

/** Today's header list for synthesizeAndParse: the provider's headers, or, when Graph sent none at all, the essential
 *  ones rebuilt from the structured fields, in today's order and format. */
function headersOf(r: Rebuilt): { name: string; value: string }[] {
  const headers = r.headers.map((h) => ({ name: h.name, value: h.value }));
  if (r.transportHeaders) {
    // The structured part is filled exactly when Graph sent no transport headers (the graph-mail connector sends its
    // structured address fallback only then): both at once is a form no connector produces.
    if (r.structured !== null) return internal();
    return headers;
  }
  const s = r.structured;
  if (s === null || headers.length > 0) return internal();
  const from = fromOf(s.from);
  headers.push(
    { name: 'From', value: from === null ? '' : addr([from]) },
    { name: 'To', value: addr(addressesOf(s.to, FALLBACK_ADDRESSES_MAX)) },
    { name: 'Cc', value: addr(addressesOf(s.cc, FALLBACK_ADDRESSES_MAX)) },
    { name: 'Bcc', value: addr(addressesOf(s.bcc, FALLBACK_ADDRESSES_MAX)) },
    { name: 'Reply-To', value: addr(addressesOf(s.replyTo, FALLBACK_ADDRESSES_MAX)) },
    { name: 'Subject', value: s.subject ?? '' },
    { name: 'Message-ID', value: s.messageId ?? '' },
    { name: 'Date', value: s.receivedAt === null ? '' : new Date(s.receivedAt).toUTCString() },
  );
  return headers;
}

/** mail_get's result (today's get after messageMeta): the raw form parsed as iCloud mail, or the rebuilt form. */
export async function presentGraphMessage(f: MailLinkedFetchedDto, gid: string, maxChars: number): Promise<MailMessage> {
  const common = commonOf(f.summary, gid);
  if (f.form === 'raw') {
    // Today reads the raw form with the full-parse bound as its cap. The parse and the output both use Graph's size
    // property when there is one.
    if (!isFullParse(f.bytes.byteLength)) return internal();
    const sizeBytes = f.providerSize ?? f.bytes.byteLength;
    return messageFromParsed(await parseMessage(f.bytes, { sizeBytes, maxChars }), { ...common, sizeBytes });
  }
  const r = f.rebuilt;
  const p = await synthesizeAndParse({
    headers: headersOf(r),
    body: r.body === null ? null : { kind: r.body.kind, content: r.body.content },
    attachments: r.attachments.map((x) => ({ filename: x.filename, mimeType: x.mimeType, sizeBytes: x.sizeBytes, inline: x.inline })),
    maxChars,
  });
  return messageFromParsed(p, { ...common, sizeBytes: f.providerSize ?? 0 });
}

/** mail_get_attachment's result: today's extractAttachment over the raw message, with the size today passes. */
export async function presentGraphAttachment(f: AttachmentFetched, index: number, maxChars: number): Promise<AttachmentContent> {
  return extractAttachment(f.bytes, index, { sizeBytes: f.sizeBytes, maxChars });
}
