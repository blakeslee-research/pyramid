// Shared pieces of the two linked-account mail services (DESIGN §14.5): argument re-validation, address and snippet
// hygiene, and the conversion of a message into the same DTOs the iCloud service returns. Every content field goes
// through the same functions as iCloud mail (parseMessage, parseHeaderFields, untrusted, sanitizeHeaderValue).
import { normalizeAddress } from '../../core/address';
import { sanitizeBodyText, sanitizeText, untrusted, type UntrustedText } from '../../core/content';
import { b64urlEncode } from '../../core/crypto';
import { BridgeError } from '../../core/errors';
import { LIMITS } from '../../core/limits';
import type { AttachmentMeta, EmailAddress, MailFlags, MailMessage, MailSearchQuery } from '../../core/services';
import { safeDisplayName } from '../mime/headers';
import { parseMessage, type ParsedMessage } from '../mime/parse';

/** Same bounds as the iCloud service (mail/service.ts). */
export const LIST_ADDRESSES_MAX = 20;
export const GET_ADDRESSES_MAX = 50;
export const ATTACHMENTS_LISTED_MAX = 100;

export function capAddresses(list: readonly EmailAddress[], max: number): EmailAddress[] {
  return list.slice(0, max);
}

export function errName(e: unknown): string {
  return e instanceof Error ? e.constructor.name : typeof e;
}

const invalid = (field: string): BridgeError => new BridgeError('invalid_input', { field });
const LINE_RE = /^[^\u0000-\u001f\u007f-\u009f]*$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const SEARCH_KEYS = ['folder', 'from', 'to', 'subject', 'text', 'since', 'before', 'unreadOnly', 'flaggedOnly', 'limit', 'cursor', 'includeSnippets'];

export interface SearchArgs {
  folder: string; from?: string; to?: string; subject?: string; text?: string; since?: string; before?: string;
  unreadOnly: boolean; flaggedOnly: boolean; limit: number; cursor?: string; includeSnippets: boolean;
}

/** Re-validates a search query (the tool layer validated it already; services never trust their caller). */
export function searchArgs(q: MailSearchQuery): SearchArgs {
  if (q === null || typeof q !== 'object' || Array.isArray(q)) throw invalid('query');
  const o = q as unknown as Record<string, unknown>;
  for (const k of Object.keys(o)) if (!SEARCH_KEYS.includes(k)) throw invalid(k);
  const line = (k: string, min: number): string | undefined => {
    const v = o[k];
    if (v === undefined) return undefined;
    if (typeof v !== 'string' || v.length < min || v.length > 200 || !LINE_RE.test(v)) throw invalid(k);
    return v;
  };
  const date = (k: string): string | undefined => {
    const v = o[k];
    if (v === undefined) return undefined;
    if (typeof v !== 'string' || !DATE_RE.test(v) || Number.isNaN(Date.parse(`${v}T00:00:00Z`))) throw invalid(k);
    return v;
  };
  const bool = (k: string): boolean | undefined => {
    const v = o[k];
    if (v !== undefined && typeof v !== 'boolean') throw invalid(k);
    return v as boolean | undefined;
  };
  const folder = line('folder', 1);
  if (folder === undefined) throw invalid('folder');
  const limit = o.limit;
  if (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1 || limit > LIMITS.mailSearchMax) throw invalid('limit');
  const includeSnippets = bool('includeSnippets');
  if (includeSnippets === undefined) throw invalid('includeSnippets');
  const cursor = o.cursor;
  if (cursor !== undefined && typeof cursor !== 'string') throw invalid('cursor');
  const out: SearchArgs = { folder, unreadOnly: bool('unreadOnly') === true, flaggedOnly: bool('flaggedOnly') === true, limit, includeSnippets };
  for (const k of ['from', 'to', 'subject', 'text'] as const) {
    const v = line(k, 0)?.trim();
    if (v !== undefined && v.length > 0) out[k] = v;
  }
  const since = date('since');
  const before = date('before');
  if (since !== undefined) out.since = since;
  if (before !== undefined) out.before = before;
  if (typeof cursor === 'string') out.cursor = cursor;
  return out;
}

/** The fields of a search that its cursor binds (not the page size or the snippet choice), as for iCloud. */
export function searchHashInput(a: SearchArgs): Record<string, unknown> {
  return {
    folder: a.folder, from: a.from, to: a.to, subject: a.subject, text: a.text, since: a.since, before: a.before,
    unreadOnly: a.unreadOnly || undefined, flaggedOnly: a.flaggedOnly || undefined,
  };
}

export function intArg(v: unknown, field: string, min: number, max: number): number {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < min || v > max) throw invalid(field);
  return v;
}

export function maxCharsArg(o: unknown): number {
  if (o === null || typeof o !== 'object' || Array.isArray(o)) throw invalid('options');
  const keys = Object.keys(o);
  if (keys.some((k) => k !== 'maxChars')) throw invalid('options');
  return intArg((o as { maxChars?: unknown }).maxChars, 'maxChars', 1000, LIMITS.bodyCharsMax);
}

/** A provider's structured address ({name, address}) as an EmailAddress; null when the address is not valid. */
export function structuredAddress(name: unknown, address: unknown): EmailAddress | null {
  if (typeof address !== 'string') return null;
  const a = normalizeAddress(address);
  if (a === null) return null;
  return { name: safeDisplayName(name), address: a };
}

/** A provider-made plain-text preview: sanitized and its ⟪ ⟫ turned into « » (sanitizeBodyText, as every other snippet
 *  and body; one character for one, so lengths and the cut do not move), whitespace collapsed, ≤ snippetChars.
 *  Empty → null. */
export function plainSnippet(s: unknown): UntrustedText | null {
  if (typeof s !== 'string') return null;
  const flat = sanitizeBodyText(s).replace(/\s+/g, ' ').trim();
  return flat.length === 0 ? null : untrusted(flat, LIMITS.snippetChars);
}

const NAMED_ENTITIES: Readonly<Record<string, string>> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };

/** Gmail's snippet is HTML-escaped text: undo the escaping (no markup is interpreted). */
export function unescapeHtmlText(s: string): string {
  return s.replace(/&(#x[0-9a-fA-F]{1,6}|#[0-9]{1,7}|[a-zA-Z]{2,6});/g, (m, e: string) => {
    if (e[0] === '#') {
      const cp = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isInteger(cp) && cp > 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff) ? String.fromCodePoint(cp) : '';
    }
    return NAMED_ENTITIES[e.toLowerCase()] ?? m;
  });
}

/** Runs `fn` over `items` with at most `n` in flight; results in input order. The first failure rejects. */
export async function mapLimit<T, R>(items: readonly T[], n: number, fn: (item: T, i: number) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]!, i);
    }
  };
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, worker));
  return out;
}

/** The MailMessage of a parsed message (same mapping as mail/service.ts `get`), plus `unsubscribe` as the LAST key, only
 *  when the parse found usable List-Unsubscribe addresses (absent otherwise, never null). `body` is the parse's own
 *  object, so a head-and-tail body keeps its `middleCut` flag for the result cap. */
export function messageFromParsed(p: ParsedMessage, m: {
  id: string; folder: string; dateFallback: string | null; flags: MailFlags; sizeBytes: number;
}): MailMessage {
  const attachments = p.attachments.slice(0, ATTACHMENTS_LISTED_MAX);
  return {
    id: m.id, folder: m.folder, date: p.date ?? m.dateFallback,
    from: capAddresses(p.from, GET_ADDRESSES_MAX), to: capAddresses(p.to, GET_ADDRESSES_MAX), cc: capAddresses(p.cc, GET_ADDRESSES_MAX),
    subject: p.subject, snippet: null, flags: m.flags, sizeBytes: m.sizeBytes,
    hasAttachments: p.attachmentsComplete ? p.attachments.length > 0 : p.attachments.length > 0 ? true : null,
    replyTo: capAddresses(p.replyTo, GET_ADDRESSES_MAX), bcc: capAddresses(p.bcc, GET_ADDRESSES_MAX),
    messageIdHeader: p.messageIdHeader, inReplyTo: p.inReplyTo, body: p.body, bodySource: p.bodySource,
    attachments, attachmentsComplete: p.attachmentsComplete && p.attachments.length <= ATTACHMENTS_LISTED_MAX,
    ...(p.unsubscribe !== undefined ? { unsubscribe: p.unsubscribe } : {}),
  };
}

/** Headers kept when a large message is rebuilt from the provider's structured form (see synthesizeAndParse). Restated,
 *  and tied to this set by tests, as SYNTH_HEADER_NAMES (./graph) and REBUILT_HEADER_NAMES (./gmail): change all together.
 *  The two List-Unsubscribe names carry the unsubscribe field of a rebuilt message. */
const SYNTH_HEADERS: ReadonlySet<string> = new Set([
  'from', 'to', 'cc', 'bcc', 'reply-to', 'subject', 'date', 'message-id', 'in-reply-to', 'references',
  'list-unsubscribe', 'list-unsubscribe-post',
]);
/** UTF-16 units kept of one header value a provider sends as a list of headers (a value of exactly this length may have been
 *  cut: the mail filter's src/gateway/mail-filter/facts.ts then treats its address list as incomplete). */
export const PROVIDER_HEADER_MAX = 8_000;
/** Largest body (UTF-16 units) taken from a large message's structured form. */
const SYNTH_BODY_MAX = LIMITS.partialFetchBytes;

function base64Lines(s: string): string {
  const std = b64urlEncode(s).replace(/-/g, '+').replace(/_/g, '/');
  const padded = std + '='.repeat((4 - (std.length % 4)) % 4);
  return padded.replace(/.{1,76}/g, (l) => `${l}\r\n`);
}

/**
 * Large messages (over LIMITS.fullParseMaxBytes, usually because of attachments) are not fetched raw. Their headers
 * and one body part (HTML preferred, else plain text) come from the provider's structured form instead and are run
 * through the same parser, so the result has the same hygiene; the attachments are listed from the provider's
 * metadata and are not readable (as for large iCloud messages: attachmentsComplete false, readable false).
 */
export async function synthesizeAndParse(input: {
  headers: readonly { name: string; value: string }[];
  body: { kind: 'html' | 'text'; content: string } | null;
  attachments: readonly { filename: string | null; mimeType: string; sizeBytes: number; inline: boolean }[];
  maxChars: number;
}): Promise<ParsedMessage> {
  let head = '';
  let n = 0;
  for (const h of input.headers) {
    const name = typeof h.name === 'string' ? h.name.toLowerCase() : '';
    if (!SYNTH_HEADERS.has(name) || typeof h.value !== 'string' || ++n > 200) continue;
    head += `${name}: ${h.value.replace(/[\r\n\u0000]+/g, ' ').slice(0, PROVIDER_HEADER_MAX)}\r\n`;
  }
  const kind = input.body?.kind === 'html' ? 'text/html' : 'text/plain';
  const content = (input.body?.content ?? '').slice(0, SYNTH_BODY_MAX);
  const raw = `${head}MIME-Version: 1.0\r\nContent-Type: ${kind}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n${base64Lines(content)}`;
  const bytes = new TextEncoder().encode(raw);
  // A body sliced at SYNTH_BODY_MAX has no known end: start-only cut (slice gives exactly min(length, max) units, so
  // equal lengths mean nothing was sliced off).
  const endKnown = content.length === (input.body?.content.length ?? 0);
  const p = await parseMessage(bytes, { sizeBytes: bytes.byteLength, maxChars: input.maxChars, endKnown });
  const attachments: AttachmentMeta[] = input.attachments.slice(0, ATTACHMENTS_LISTED_MAX).map((a, index) => ({
    index,
    filename: a.filename === null ? null : untrusted(sanitizeText(a.filename).replace(/[\r\n]+/g, ' '), 255),
    mimeType: /^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$/.test(a.mimeType.toLowerCase()) ? a.mimeType.toLowerCase() : 'application/octet-stream',
    sizeBytes: Number.isFinite(a.sizeBytes) && a.sizeBytes >= 0 ? Math.floor(a.sizeBytes) : 0,
    inline: a.inline,
    readable: false,
  }));
  if (content.length < (input.body?.content.length ?? 0)) p.body.truncated = true;
  return { ...p, attachments, attachmentsComplete: false, hasAttachments: attachments.length > 0 };
}

/** UTC midnight of a 'YYYY-MM-DD' date, in seconds. */
export function dateToEpochSec(d: string): number {
  return Math.floor(Date.parse(`${d}T00:00:00Z`) / 1000);
}

/** Removes characters that would break out of a quoted search term (quotes, backslashes, controls). */
export function quoteTerm(s: string): string {
  return `"${s.replace(/["\\\u0000-\u001f]/g, ' ').replace(/\s+/g, ' ').trim()}"`;
}
