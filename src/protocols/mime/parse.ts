// Message parsing (DESIGN s.9.1 "Full message", s.6.7, s.6.8): a postal-mime wrapper producing safe DTO parts.
// Everything returned is untrusted third-party data: text goes through sanitizeText / htmlToSafeText (which drops
// hidden elements, comments, images and scripts and never fetches anything), header values through
// sanitizeHeaderValue, addresses through normalizeAddress (display names posing as addresses are dropped),
// Message-IDs through the s.9.3 syntax check.
import PostalMime, { type Address, type Email } from 'postal-mime';
import { normalizeAddress } from '../../core/address';
import { BODY_CUT, chooseBodySource, cutHeadTail } from '../../core/body-text';
import {
  htmlToSafeFullText, htmlToSafeText, sanitizeBodyText, sanitizeText, truncateChars, untrusted, type UntrustedText,
} from '../../core/content';
import { BridgeError } from '../../core/errors';
import { LIMITS } from '../../core/limits';
import { type MailUnsubscribe, unsubscribeFromHeaders } from '../../core/list-unsubscribe';
import type { AttachmentContent, AttachmentMeta, EmailAddress } from '../../core/services';
import { HEADER_VALUE_MAX, safeDisplayName, sanitizeHeaderValue, validMessageId, validMessageIdList } from './headers';

/** postal-mime options of s.9.1. */
export const PARSE_OPTIONS = Object.freeze({ attachmentEncoding: 'arraybuffer', maxNestingDepth: 20, maxPartCount: 500 } as const);

/** At most this many addresses are returned per address field. */
export const MAX_ADDRESSES_PER_FIELD = 200;

/** Attachment types that can be returned as text (s.9.1 step 5). */
const READABLE_EXACT: ReadonlySet<string> = new Set(['message/rfc822', 'application/json', 'application/ics']);
const MIME_TYPE_RE = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$/;
/** postal-mime re-encodes these as UTF-8 itself, whatever the declared charset. */
const UTF8_REENCODED: ReadonlySet<string> = new Set(['text/calendar', 'application/ics']);

export interface ParsedMessage {
  date: string | null;                      // ISO 8601 (UTC) or null
  from: EmailAddress[]; to: EmailAddress[]; cc: EmailAddress[]; bcc: EmailAddress[]; replyTo: EmailAddress[];
  subject: UntrustedText;                   // header-sanitized (single line), <= 998 chars
  messageIdHeader: string | null;           // only if it matches the s.9.3 syntax
  inReplyTo: string | null;                 // first valid id, else null
  references: string[];                     // valid ids only, last 20
  body: UntrustedText;
  bodySource: 'text' | 'html' | 'none';
  attachments: AttachmentMeta[];
  attachmentsComplete: boolean;             // false on the partial path (message > fullParseMaxBytes)
  hasAttachments: boolean;
  /** The validated List-Unsubscribe addresses of the root headers; the key is absent when none is usable. */
  unsubscribe?: MailUnsubscribe;
}

export interface HeaderSummary {
  date: string | null;
  from: EmailAddress[]; to: EmailAddress[]; cc: EmailAddress[];
  subject: UntrustedText;
  messageIdHeader: string | null;
  hasAttachments: boolean | null;           // true for multipart/mixed, else null (s.9.1 listing)
}


/**
 * postal-mime with two runtime observations (postal-mime 4.2.1 internals, used defensively; if they ever stop
 * firing, the result fails safe):
 * - the declared charset of each attachment part (else attachments decode as UTF-8);
 * - whether `text` is pure text/plain, or contains postal-mime's own HTML->text rendering of an HTML-only part
 *   (which keeps hidden text). Unknown -> treated as impure, so the HTML goes through htmlToSafeText instead.
 */
class ObservingParser extends PostalMime {
  readonly charsets = new WeakMap<object, string>();

  // Called by postal-mime for every attachment part (not for attachments of inline nested messages).
  collectAttachment(node: unknown, ...rest: unknown[]): void {
    const base = (PostalMime.prototype as unknown as { collectAttachment?: (...a: unknown[]) => void }).collectAttachment;
    if (typeof base !== 'function') return;
    base.call(this, node, ...rest);
    const list = (this as unknown as { attachments?: unknown }).attachments;
    const charset = (node as { contentType?: { parsed?: { params?: { charset?: unknown } } } } | null)
      ?.contentType?.parsed?.params?.charset;
    if (Array.isArray(list) && list.length > 0 && typeof charset === 'string' && charset.length <= 64) {
      const last: unknown = list[list.length - 1];
      if (last !== null && typeof last === 'object') this.charsets.set(last, charset);
    }
  }

  /** True only when every text entry that has an HTML representation also has its own plain one. */
  textIsPure(): boolean {
    const map = (this as unknown as { textMap?: unknown }).textMap;
    if (!(map instanceof Map)) return false;
    for (const entry of map.values()) {
      if (entry === null || typeof entry !== 'object') return false;
      if ('html' in entry && !('plain' in entry)) return false;
    }
    return true;
  }
}

async function runParser(raw: Uint8Array): Promise<{ email: Email; parser: ObservingParser }> {
  const parser = new ObservingParser(PARSE_OPTIONS);
  try {
    const email = await parser.parse(raw);
    return { email, parser };
  } catch (e) {
    const code = (e as { code?: unknown } | null)?.code;
    if (code === 'EMAXNESTINGDEPTH' || code === 'EMAXHEADERSIZE' || code === 'EMAXPARTCOUNT' || code === 'EMAXFORWARDEDADDRESSES') {
      throw new BridgeError('too_large', { reason: 'mime_limits' });
    }
    throw new BridgeError('unsupported', { reason: 'mime_parse' });
  }
}

/** Mailboxes (groups flattened) -> bare normalized addresses with hygienic display names; invalid addresses dropped. */
export function toEmailAddresses(v: Address | readonly Address[] | undefined | null): EmailAddress[] {
  if (v === undefined || v === null) return [];
  const list: readonly Address[] = Array.isArray(v) ? v : [v as Address];
  const out: EmailAddress[] = [];
  const push = (name: unknown, address: unknown): void => {
    if (out.length >= MAX_ADDRESSES_PER_FIELD || typeof address !== 'string') return;
    const a = normalizeAddress(address);
    if (a === null) return;
    out.push({ name: safeDisplayName(name), address: a });
  };
  for (const item of list) {
    if (item === null || typeof item !== 'object') continue;
    if (Array.isArray(item.group)) for (const m of item.group) push(m?.name, m?.address);
    else push(item.name, item.address);
  }
  return out;
}

function isoDate(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const ms = Date.parse(v);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

function cleanMimeType(v: unknown): string {
  const t = typeof v === 'string' ? v.trim().toLowerCase() : '';
  return MIME_TYPE_RE.test(t) ? t : 'application/octet-stream';
}

function isReadableType(mimeType: string): boolean {
  return mimeType.startsWith('text/') || READABLE_EXACT.has(mimeType);
}

function byteSize(c: unknown): number {
  if (c instanceof ArrayBuffer) return c.byteLength;
  if (ArrayBuffer.isView(c)) return c.byteLength;
  if (typeof c === 'string') return new TextEncoder().encode(c).byteLength;
  return 0;
}

function toBytes(c: unknown): Uint8Array {
  if (c instanceof ArrayBuffer) return new Uint8Array(c);
  if (ArrayBuffer.isView(c)) return new Uint8Array(c.buffer, c.byteOffset, c.byteLength);
  if (typeof c === 'string') return new TextEncoder().encode(c);
  return new Uint8Array(0);
}

/** Decodes by the declared charset; an unknown or missing label falls back to UTF-8 (never fatal). */
export function decodeCharset(bytes: Uint8Array, charset: string | undefined): string {
  if (charset !== undefined) {
    try {
      return new TextDecoder(charset.trim().toLowerCase()).decode(bytes);
    } catch {
      // unknown label: fall through
    }
  }
  return new TextDecoder('utf-8').decode(bytes);
}

/**
 * Which version of the body is shown, and its WHOLE text (sanitized, ⟪ ⟫ from the mail neutralized, not yet cut).
 * 'snippet' keeps the choice made before the body-choice rule: the plain text when it is non-empty and pure (or there is
 * no HTML), else the HTML, else none; it never converts the HTML to measure, and it converts HTML in plain mode (no
 * ⟪…⟫ notes, no address over 200 characters: src/core/content.ts HtmlTextOptions.snippet). 'read' (mail_get, compose
 * originals) applies the rule of src/core/body-text.ts: with a pure plain part AND an HTML part, the HTML version is
 * shown when the plain one has at most half its visible characters and at least 200 fewer. The HTML is converted at
 * most once for the choice: the conversion made to measure is the body when the HTML is chosen, and it is given the
 * plain part's text so that a long link address the plain part shows is shown in the HTML version too
 * (src/core/link-render.ts, THE PLAIN PART).
 */
function chooseBody(email: Email, pure: boolean, mode: 'read' | 'snippet'): { clean: string; bodySource: ParsedMessage['bodySource'] } {
  const text = typeof email.text === 'string' ? email.text : '';
  const html = typeof email.html === 'string' ? email.html : '';
  const measured: { plain?: string; html?: string } = {};
  const source = chooseBodySource({ text, html, pure, mode }, () => {
    measured.plain = sanitizeBodyText(text);
    const h = htmlToSafeFullText(html, { plainPart: measured.plain });
    measured.html = h.clean;
    return { plain: measured.plain, html: h.clean, annotationVisibleChars: h.annotationVisibleChars };
  });
  if (source === 'text') return { clean: measured.plain ?? sanitizeBodyText(text), bodySource: 'text' };
  if (source === 'html') return { clean: measured.html ?? htmlToSafeFullText(html, mode === 'snippet' ? { snippet: true } : {}).clean, bodySource: 'html' };
  return { clean: '', bodySource: 'none' };
}

/** untrusted() for body text that does not pass the link run: sanitized, ⟪ ⟫ neutralized, then cut at the start. */
function untrustedBodyText(raw: string, maxChars: number): UntrustedText {
  const clean = sanitizeBodyText(raw);
  const t = truncateChars(clean, maxChars);
  return { kind: 'untrusted', text: t.text, truncated: t.truncated, originalChars: clean.length };
}

function attachmentMeta(email: Email, complete: boolean): AttachmentMeta[] {
  return email.attachments.map((a, index) => {
    const mimeType = cleanMimeType(a.mimeType);
    const sizeBytes = byteSize(a.content);
    const name = sanitizeHeaderValue(a.filename ?? '');
    return {
      index,
      filename: name.length > 0 ? untrusted(name, 255) : null,
      mimeType,
      sizeBytes,
      inline: a.disposition === 'inline' || a.related === true,
      readable: complete && isReadableType(mimeType) && sizeBytes <= LIMITS.readableAttachmentMaxBytes,
    };
  });
}

/** Whether a message of `sizeBytes` (RFC822.SIZE) gets the full parse (s.9.1 step 2) rather than the partial one. */
export function isFullParse(sizeBytes: number): boolean {
  return Number.isFinite(sizeBytes) && sizeBytes >= 0 && sizeBytes <= LIMITS.fullParseMaxBytes;
}

/**
 * Parses a fetched message (s.9.1 "Full message").
 * - `sizeBytes` (RFC822.SIZE) <= fullParseMaxBytes and `raw` <= fullParseMaxBytes: full parse, `attachmentsComplete: true`.
 * - Otherwise the partial path: only the first `partialFetchBytes` of `raw` are parsed (truncation tolerated), the body
 *   is marked truncated, attachments are listed as parsed with `readable: false`, `attachmentsComplete: false`.
 * The body is the version chooseBody picks in 'read' mode. A body longer than `maxChars` keeps its start AND its end
 * around the middle marker (cutHeadTail, src/core/body-text.ts; `body.middleCut: true`), but only when the true end of the
 * message is here: on the partial path, or when the caller says the body it rebuilt was sliced (`endKnown: false`), it
 * keeps its start only, exactly as before. Under that same condition a body that fits `maxChars` and is at least
 * BODY_CUT.minMaxChars (1,000) characters long is the whole email through its end: it is flagged (`body.wholeText: true`,
 * never rendered) so that the result-size cap, if it must shorten it, keeps its start and its end too. `unsubscribe`:
 * the root List-Unsubscribe headers (src/core/list-unsubscribe.ts), absent when nothing usable survives.
 * Attachment contents are not retained. Errors: too_large{reason:'mime_limits'}, unsupported{reason:'mime_parse'}.
 */
export async function parseMessage(raw: Uint8Array, o: { sizeBytes: number; maxChars: number; endKnown?: boolean }): Promise<ParsedMessage> {
  if (!(raw instanceof Uint8Array)) throw new BridgeError('internal');
  const complete = isFullParse(o.sizeBytes) && raw.byteLength <= LIMITS.fullParseMaxBytes;
  const input = complete ? raw : raw.subarray(0, Math.min(raw.byteLength, LIMITS.partialFetchBytes));
  const { email, parser } = await runParser(input);
  const { clean, bodySource } = chooseBody(email, parser.textIsPure(), 'read');
  const endKnown = complete && o.endKnown !== false;
  const cut = cutHeadTail(clean, o.maxChars, { endKnown });
  const fields = { kind: 'untrusted', text: cut.text, truncated: cut.truncated, originalChars: cut.originalChars } as const;
  const body: UntrustedText = cut.middleCut === true
    ? { ...fields, middleCut: true }
    : endKnown && !cut.truncated && cut.originalChars >= BODY_CUT.minMaxChars ? { ...fields, wholeText: true } : { ...fields };
  if (!complete) body.truncated = true;
  const attachments = attachmentMeta(email, complete);
  const unsubscribe = unsubscribeFromHeaders(email.headers);
  return {
    date: isoDate(email.date),
    from: toEmailAddresses(email.from), to: toEmailAddresses(email.to), cc: toEmailAddresses(email.cc),
    bcc: toEmailAddresses(email.bcc), replyTo: toEmailAddresses(email.replyTo),
    subject: untrusted(sanitizeHeaderValue(email.subject ?? ''), HEADER_VALUE_MAX),
    messageIdHeader: validMessageId(email.messageId),
    inReplyTo: validMessageIdList(email.inReplyTo, Number.MAX_SAFE_INTEGER)[0] ?? null,
    references: validMessageIdList(email.references),
    body, bodySource, attachments,
    attachmentsComplete: complete,
    hasAttachments: attachments.length > 0,
    ...(unsubscribe !== null ? { unsubscribe } : {}),
  };
}

/**
 * Text of one readable attachment (mail_get_attachment). Message > fullParseMaxBytes -> too_large{limit:4194304};
 * no such index -> not_found{field:'index'}; not a text-like type -> unsupported{reason:'binary_attachment'};
 * text-like but > readableAttachmentMaxBytes -> too_large{limit:2097152}. HTML goes through htmlToSafeText.
 */
export async function extractAttachment(
  raw: Uint8Array, index: number, o: { sizeBytes: number; maxChars: number },
): Promise<AttachmentContent> {
  if (!(raw instanceof Uint8Array)) throw new BridgeError('internal');
  if (!isFullParse(o.sizeBytes) || raw.byteLength > LIMITS.fullParseMaxBytes) {
    throw new BridgeError('too_large', { limit: LIMITS.fullParseMaxBytes });
  }
  if (!Number.isInteger(index) || index < 0) throw new BridgeError('invalid_input', { field: 'index' });
  const { email, parser } = await runParser(raw);
  const a = email.attachments[index];
  if (a === undefined) throw new BridgeError('not_found', { field: 'index' });
  const mimeType = cleanMimeType(a.mimeType);
  if (!isReadableType(mimeType)) throw new BridgeError('unsupported', { reason: 'binary_attachment' });
  const bytes = toBytes(a.content);
  if (bytes.byteLength > LIMITS.readableAttachmentMaxBytes) throw new BridgeError('too_large', { limit: LIMITS.readableAttachmentMaxBytes });
  const charset = UTF8_REENCODED.has(mimeType) ? undefined : parser.charsets.get(a);
  const decoded = decodeCharset(bytes, charset);
  // HTML through the link run, plain text through sanitizeBodyText: either way ⟪ ⟫ from the mail come out as « ». The
  // start only is kept (no head and tail for attachments).
  const text: UntrustedText = mimeType === 'text/html'
    ? { kind: 'untrusted', ...htmlToSafeText(decoded, o.maxChars) }
    : untrustedBodyText(decoded, o.maxChars);
  return { index, mimeType, text };
}

const CRLF2 = new Uint8Array([0x0d, 0x0a, 0x0d, 0x0a]);

/** A header block parsed as `headerBytes + CRLF CRLF`, or null when postal-mime cannot parse it. */
async function headerEmail(headerBytes: Uint8Array): Promise<Email | null> {
  const buf = new Uint8Array(headerBytes.byteLength + CRLF2.byteLength);
  buf.set(headerBytes);
  buf.set(CRLF2, headerBytes.byteLength);
  try {
    return (await runParser(buf)).email;
  } catch {
    return null;
  }
}

/** A mailbox as the header states it: nothing validated, dropped or capped (an address may be '' or no address at all). */
export interface RawMailbox { readonly name: string | null; readonly address: string }
/** The fields of a header block before the presenters' address rules (parseRawHeaderFields). */
export interface RawHeaderFields { readonly from: readonly RawMailbox[]; readonly to: readonly RawMailbox[]; readonly cc: readonly RawMailbox[]; readonly subject: UntrustedText }

function rawMailboxes(v: Address | readonly Address[] | undefined): RawMailbox[] {
  if (v === undefined || v === null) return [];
  const list: readonly Address[] = Array.isArray(v) ? v : [v as Address];
  return list.flatMap((x) => (Array.isArray(x.group) ? x.group : [x])).map((m) => ({
    name: typeof m.name === 'string' ? m.name : null, address: typeof m.address === 'string' ? m.address : '',
  }));
}

/**
 * The same header block as parseHeaderFields reads, for a reader that must know what it could NOT read (the owner's mail
 * filter): every mailbox of From, To and Cc with its address as written (groups flattened), where parseHeaderFields leaves
 * out what it does not accept; the same subject; and null, not an empty summary, when the block cannot be parsed. For
 * judging only: these addresses are raw third-party text and are never shown.
 */
export async function parseRawHeaderFields(headerBytes: Uint8Array): Promise<RawHeaderFields | null> {
  const email = await headerEmail(headerBytes);
  if (email === null) return null;
  return {
    from: rawMailboxes(email.from), to: rawMailboxes(email.to), cc: rawMailboxes(email.cc),
    subject: untrusted(sanitizeHeaderValue(email.subject ?? ''), HEADER_VALUE_MAX),
  };
}

/**
 * Listing headers (s.9.1 "Listing fetch"): `BODY[HEADER.FIELDS (...)]` bytes, parsed as `headerBytes + CRLF CRLF`.
 * A header block postal-mime cannot parse yields an empty summary rather than failing the listing.
 */
export async function parseHeaderFields(headerBytes: Uint8Array): Promise<HeaderSummary> {
  const email = await headerEmail(headerBytes);
  if (email === null) {
    return { date: null, from: [], to: [], cc: [], subject: untrusted('', 0), messageIdHeader: null, hasAttachments: null };
  }
  const ct = email.headers.find((h) => h.key === 'content-type')?.value ?? '';
  return {
    date: isoDate(email.date),
    from: toEmailAddresses(email.from), to: toEmailAddresses(email.to), cc: toEmailAddresses(email.cc),
    subject: untrusted(sanitizeHeaderValue(email.subject ?? ''), HEADER_VALUE_MAX),
    messageIdHeader: validMessageId(email.messageId),
    hasAttachments: /^\s*multipart\/mixed\b/i.test(ct) ? true : null,
  };
}

/**
 * Snippet from the first `snippetFetchBytes` of a message (s.9.1): truncation tolerated; text, else safe HTML text
 * (chooseBody in 'snippet' mode: the choice made before the body-choice rule, never measured; the HTML is converted in
 * plain mode: links as `text [address]` up to 200 characters, no ⟪…⟫ note, a longer address simply left out, as before
 * the link rule; ⟪ ⟫ from the mail are neutralized in both); whitespace collapsed; first `maxChars` (default 240) chars.
 * Any failure -> null.
 */
export async function snippetFromPartial(bytes: Uint8Array, maxChars: number = LIMITS.snippetChars): Promise<UntrustedText | null> {
  try {
    const { email, parser } = await runParser(bytes.subarray(0, Math.min(bytes.byteLength, LIMITS.snippetFetchBytes)));
    const { clean, bodySource } = chooseBody(email, parser.textIsPure(), 'snippet');
    if (bodySource === 'none') return null;
    const flat = sanitizeText(truncateChars(clean, LIMITS.snippetFetchBytes).text).replace(/\s+/g, ' ').trim();
    return untrusted(flat, maxChars);
  } catch {
    return null;
  }
}
