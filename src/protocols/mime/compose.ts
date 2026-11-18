// Message composition (DESIGN s.9.3, SEC-19, SEC-44). Pure: no I/O.
// The header set and order are fixed; From is fixed (the caller passes cfg.mail.address); every header value is
// sanitized whatever its source; every address is bare; Message-IDs from an original are syntax-checked; Bcc is
// written for drafts, never for a message that is submitted over SMTP (the envelope carries Bcc there). S2: a send-mode
// message submitted through a REST recipe (graph-sendmail, gmail-send) keeps its Bcc header (`sendBccHeader`): those
// providers take every recipient from the To, Cc and Bcc HEADERS and remove Bcc before delivery. Without the option the
// output is byte for byte what it always was.
import { normalizeAddress } from '../../core/address';
import { sanitizeText, truncateChars } from '../../core/content';
import { BridgeError } from '../../core/errors';
import { LIMITS } from '../../core/limits';
import {
  bareAddresses, formatAddressHeader, formatDate, formatHeader, MAX_REFERENCES, newMessageId, sanitizeHeaderValue,
  validMessageId, validMessageIdList,
} from './headers';
import type { ParsedMessage } from './parse';

/** The parts of an existing message that a reply or forward uses. Every field is untrusted and re-sanitized here. */
export interface OriginalMessage {
  subject: string | null;
  from: readonly string[];          // addresses (display names are never used)
  replyTo: readonly string[];
  to: readonly string[];
  date: string | null;              // ISO 8601 (as from parse.ts) or any Date.parse-able string
  messageIdHeader: string | null;   // dropped unless it matches the s.9.3 syntax
  references: readonly string[] | string | null;
  text: string;                     // the original's body as safe text
}

export interface ComposeInput {
  /** 'send' -> no Bcc header (Bcc recipients are envelope-only) unless `sendBccHeader`; 'draft' -> Bcc header and X-Generated-By. */
  mode: 'send' | 'draft';
  /** The fixed sender: cfg.mail.address. */
  from: string;
  to: readonly string[];
  cc?: readonly string[];
  bcc?: readonly string[];
  subject: string;
  body: string;
  /** Reply to this original (threading headers, default recipients, optional quote). Exclusive with `forward`. */
  reply?: OriginalMessage;
  /** Forward this original (forwarded-message block). Exclusive with `reply`. */
  forward?: OriginalMessage;
  /** Default true. Only affects replies. */
  quoteOriginal?: boolean;
  /** Epoch ms for the Date header. */
  now: number;
  /** Test seam for the Message-ID local part (default crypto.randomUUID()). */
  uuid?: () => string;
  /**
   * S2, send mode only: true writes the Bcc header in the SEND form too, for a message submitted through a REST recipe
   * (graph-sendmail, gmail-send), whose provider takes the recipients from the To, Cc and Bcc headers and removes Bcc
   * before delivery. The core sets it from the binding's send recipe (src/gateway/call-context.ts); absent or anything
   * but `true` (iCloud: SMTP, the envelope carries Bcc): no Bcc header in send mode, the output unchanged. Ignored in
   * draft mode (a draft always carries its Bcc header).
   */
  sendBccHeader?: boolean;
}

export interface ComposeResult {
  /** The complete RFC 5322 message: 7-bit, CRLF line endings, every line <= 998 octets. */
  bytes: Uint8Array;
  /** `<uuid@domain>` including the angle brackets, exactly as written in the Message-ID header. */
  messageIdHeader: string;
  /** Normalized, de-duplicated To + Cc + Bcc (after reply defaults). The outbound gate decides on these. */
  envelopeRecipients: string[];
}

export const QUOTE_MAX_CHARS = 20_000;
export const FORWARD_MAX_CHARS = LIMITS.composeBodyMax;
export const GENERATED_BY = 'icloud-mcp-bridge';
const FORWARD_MARKER = '---------- Forwarded message ----------';

/** Strict list of caller-supplied addresses: every entry must normalize, else invalid_input{field}. */
function strictAddresses(list: readonly string[] | undefined, field: 'to' | 'cc' | 'bcc'): string[] {
  if (list === undefined) return [];
  if (!Array.isArray(list)) throw new BridgeError('invalid_input', { field });
  const out: string[] = [];
  for (const a of list) {
    const n = typeof a === 'string' ? normalizeAddress(a) : null;
    if (n === null) throw new BridgeError('invalid_input', { field });
    if (!out.includes(n)) out.push(n);
  }
  return out;
}

/** Reply defaults (s.9.3): the original's Reply-To addresses, else its From; bare, normalized, invalid ones dropped. */
export function defaultReplyRecipients(orig: Pick<OriginalMessage, 'replyTo' | 'from'>): string[] {
  const replyTo = bareAddresses(orig.replyTo);
  return replyTo.length > 0 ? replyTo : bareAddresses(orig.from);
}

/** The reply/forward view of a parsed original (parse.ts). Compose re-sanitizes every field anyway. */
export function originalFromParsed(p: ParsedMessage): OriginalMessage {
  return {
    subject: p.subject.text,
    from: p.from.map((a) => a.address),
    replyTo: p.replyTo.map((a) => a.address),
    to: p.to.map((a) => a.address),
    date: p.date,
    messageIdHeader: p.messageIdHeader,
    references: p.references,
    text: p.body.text,
  };
}

/** User-authored body text: newlines -> LF; C0/C1 controls other than TAB and LF removed. */
function cleanBody(s: string): string {
  return s.replace(/\r\n?/g, '\n').replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, '');
}

/** The original's Date as an RFC 5322 date, or a fixed phrase. */
function describeDate(date: string | null): string {
  if (typeof date !== 'string') return 'an unknown date';
  const ms = Date.parse(sanitizeHeaderValue(date));
  return Number.isFinite(ms) ? formatDate(ms) : 'an unknown date';
}

function quoteBlock(orig: OriginalMessage): string {
  const from = bareAddresses(orig.from)[0] ?? 'an unknown sender';
  const text = truncateChars(sanitizeText(typeof orig.text === 'string' ? orig.text : ''), QUOTE_MAX_CHARS).text;
  const quoted = text.split('\n').map((l) => `> ${l}`).join('\n');
  return `\n\nOn ${describeDate(orig.date)}, ${from} wrote:\n${quoted}`;
}

function forwardBlock(orig: OriginalMessage): string {
  const text = truncateChars(sanitizeText(typeof orig.text === 'string' ? orig.text : ''), FORWARD_MAX_CHARS).text;
  return [
    '', '', FORWARD_MARKER,
    `From: ${bareAddresses(orig.from).join(', ')}`,
    `Date: ${describeDate(orig.date)}`,
    `Subject: ${sanitizeHeaderValue(orig.subject ?? '')}`,
    `To: ${bareAddresses(orig.to).join(', ')}`,
    '',
    text,
  ].join('\n');
}

// ---------------------------------------------------------------------------------------------
// Transfer encoding

const enc = new TextEncoder();
const HEX = '0123456789ABCDEF';

/** True when the body (LF line endings) is pure ASCII with every line <= 998 bytes. */
function is7bit(body: string): boolean {
  if (/[^\x00-\x7f]/.test(body)) return false;
  return body.split('\n').every((l) => l.length <= 998);
}

/**
 * Quoted-printable (RFC 2045 s.6.7) of UTF-8 text with LF line endings -> CRLF lines <= 76 chars.
 * Also encodes a line-initial `.` (=2E) and `F` of `From ` (=46) defensively.
 */
export function quotedPrintable(text: string): string {
  const out: string[] = [];
  for (const line of text.split('\n')) {
    const bytes = enc.encode(line);
    const atoms: string[] = [];
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i]!;
      const last = i === bytes.length - 1;
      const literal = (b >= 33 && b <= 126 && b !== 61) || ((b === 32 || b === 9) && !last);
      let atom = literal ? String.fromCharCode(b) : `=${HEX[b >> 4]}${HEX[b & 15]}`;
      if (i === 0 && (b === 0x2e || (b === 0x46 && line.startsWith('From ')))) atom = `=${HEX[b >> 4]}${HEX[b & 15]}`;
      atoms.push(atom);
    }
    let cur = '';
    for (let atom of atoms) {
      if (cur.length + atom.length > 75) {
        out.push(`${cur}=`);
        cur = '';
      }
      // A '.' that starts an encoded line (after a soft break) is encoded too.
      if (cur.length === 0 && atom === '.') atom = '=2E';
      cur += atom;
    }
    out.push(cur);
  }
  return out.join('\r\n');
}

// ---------------------------------------------------------------------------------------------

/** Builds the message (s.9.3). Throws `invalid_input{field}` for bad caller input and `internal` for bad config. */
export function composeMessage(i: ComposeInput): ComposeResult {
  if (i.mode !== 'send' && i.mode !== 'draft') throw new BridgeError('internal');
  const from = normalizeAddress(typeof i.from === 'string' ? i.from : '');
  if (from === null) throw new BridgeError('internal');
  const domain = from.slice(from.lastIndexOf('@') + 1);
  if (i.reply !== undefined && i.forward !== undefined) throw new BridgeError('invalid_input', { field: 'forwardId' });
  if (typeof i.subject !== 'string' || i.subject.length > LIMITS.subjectMax) throw new BridgeError('invalid_input', { field: 'subject' });
  if (typeof i.body !== 'string' || i.body.length > LIMITS.composeBodyMax) throw new BridgeError('invalid_input', { field: 'body' });

  let to = strictAddresses(i.to, 'to');
  const cc = strictAddresses(i.cc, 'cc');
  const bcc = strictAddresses(i.bcc, 'bcc');
  if (to.length === 0 && i.reply !== undefined) to = defaultReplyRecipients(i.reply);
  const envelopeRecipients: string[] = [];
  for (const a of [...to, ...cc, ...bcc]) if (!envelopeRecipients.includes(a)) envelopeRecipients.push(a);
  if (envelopeRecipients.length > LIMITS.maxRecipients) throw new BridgeError('invalid_input', { field: 'to' });
  if (i.mode === 'send' && envelopeRecipients.length === 0) throw new BridgeError('invalid_input', { field: 'to' });

  // Subject: verbatim after hygiene; empty -> Re:/Fwd: + the original subject after hygiene.
  let subject = sanitizeHeaderValue(i.subject);
  if (subject.length === 0 && i.reply !== undefined) subject = `Re: ${sanitizeHeaderValue(i.reply.subject ?? '')}`.trimEnd();
  if (subject.length === 0 && i.forward !== undefined) subject = `Fwd: ${sanitizeHeaderValue(i.forward.subject ?? '')}`.trimEnd();

  const messageIdHeader = newMessageId(domain, i.uuid ? i.uuid() : crypto.randomUUID());

  // Body.
  let body = cleanBody(i.body);
  if (i.reply !== undefined && i.quoteOriginal !== false) body += quoteBlock(i.reply);
  if (i.forward !== undefined) body += forwardBlock(i.forward);
  const sevenBit = is7bit(body);
  const encodedBody = sevenBit ? body.split('\n').join('\r\n') : quotedPrintable(body);

  // Headers, in the fixed order of s.9.3.
  const h: string[] = [];
  h.push(formatAddressHeader('From', [from]));
  if (to.length > 0) h.push(formatAddressHeader('To', to));
  if (cc.length > 0) h.push(formatAddressHeader('Cc', cc));
  if ((i.mode === 'draft' || i.sendBccHeader === true) && bcc.length > 0) h.push(formatAddressHeader('Bcc', bcc));
  h.push(formatHeader('Subject', subject, 'text'));
  h.push(formatHeader('Date', formatDate(i.now), 'structured'));
  h.push(formatHeader('Message-ID', messageIdHeader, 'structured'));
  if (i.reply !== undefined) {
    const parent = validMessageId(i.reply.messageIdHeader);
    const refs = validMessageIdList(i.reply.references, Number.MAX_SAFE_INTEGER).filter((r) => r !== parent);
    if (parent !== null) refs.push(parent);
    const kept = refs.slice(Math.max(0, refs.length - MAX_REFERENCES));
    if (parent !== null) h.push(formatHeader('In-Reply-To', parent, 'structured'));
    if (kept.length > 0) h.push(formatHeader('References', kept.join(' '), 'structured'));
  }
  h.push(formatHeader('MIME-Version', '1.0', 'structured'));
  h.push(formatHeader('Content-Type', 'text/plain; charset=utf-8', 'structured'));
  h.push(formatHeader('Content-Transfer-Encoding', sevenBit ? '7bit' : 'quoted-printable', 'structured'));
  if (i.mode === 'draft') h.push(formatHeader('X-Generated-By', GENERATED_BY, 'text'));

  const text = `${h.join('')}\r\n${encodedBody}${encodedBody.endsWith('\r\n') || encodedBody.length === 0 ? '' : '\r\n'}`;
  const bytes = enc.encode(text);
  // Invariants: 7-bit, no NUL, no bare CR/LF, lines <= 998 octets.
  if (/[^\x01-\x7f]/.test(text) || /\r(?!\n)|(?<!\r)\n/.test(text) || text.split('\r\n').some((l) => l.length > 998)) {
    throw new BridgeError('internal');
  }
  return { bytes, messageIdHeader, envelopeRecipients };
}
