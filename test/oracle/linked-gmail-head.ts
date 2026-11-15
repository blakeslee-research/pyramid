// FROZEN ORACLE - NEVER EDIT THIS FILE.
//
// What it is: a byte copy of src/linked/gmail.ts as it was at commit 20dd784, the last version of the Gmail
// mail service before it became a facade over the linked connector. Only the relative import specifiers differ from that
// file (so it resolves from test/oracle/); every other byte below the end marker is the original.
// test/unit/oracle/linked-heads.test.ts pins it: it strips this header, undoes the specifier change, and compares the result
// with the sha256 of `git show 20dd784:src/linked/gmail.ts`; any edit to the body fails it.
//
// What it is for: the 'today' side of the linked comparison tests. They drive this service and the facade (src/linked/gmail.ts)
// through identical fake-provider worlds and compare everything observable; the connector and presenter tests compare the new
// code against it too. It is test code: nothing under src/ may import it (the pin test checks that no file under src/ imports
// anything under test/).
//
// When it goes: delete it together with those comparison tests when the tool-surface phase replaces the legacy tool
// behaviour this copy defines.
// ===== end of the oracle header; below: src/linked/gmail.ts at 20dd784, byte for byte except relative import specifiers =====
// Gmail (Google Workspace) mail through the Gmail API v1, read-only (DESIGN §14.5). Every request is a GET under
// /gmail/v1/users/me/ (egress refuses anything else). Labels play the part of folders. Message bodies are fetched raw
// (format=raw) and parsed exactly like iCloud mail; messages over LIMITS.fullParseMaxBytes are rebuilt from their headers
// and one text part (format=full), with attachments listed but not readable.
import type { MailboxRole } from '../../src/core/config';
import { b64urlDecode } from '../../src/core/crypto';
import type { AppDeps, ServiceContext } from '../../src/core/context';
import { BridgeError } from '../../src/core/errors';
import { decodeCursor, decodeGmailMessageId, encodeCursor, encodeGmailMessageId, ID_PATTERNS, queryHash } from '../../src/core/ids';
import { LIMITS } from '../../src/core/limits';
import type { AttachmentContent, MailEnvelope, MailFlags, MailFolder, MailMessage, MailSearchQuery, Page, ReadMailService } from '../../src/core/services';
import { decodeCharset, extractAttachment, isFullParse, parseHeaderFields, parseMessage } from '../../src/protocols/mime/parse';
import { linkedAccountFor, openVault, parseJsonObject, type LinkedApi } from '../../src/gateway/oauth/access';
import {
  capAddresses, dateToEpochSec, errName, intArg, LIST_ADDRESSES_MAX, mapLimit, maxCharsArg, messageFromParsed, plainSnippet,
  quoteTerm, searchArgs, searchHashInput, synthesizeAndParse, unescapeHtmlText,
} from '../../src/protocols/mailrest/common';

/** System labels for the bridge's roles. Gmail has no archive label: archived mail is in "All Mail" without INBOX. */
export const GMAIL_ROLE_LABELS: Readonly<Partial<Record<MailboxRole, string>>> = Object.freeze({
  inbox: 'INBOX', sent: 'SENT', drafts: 'DRAFT', trash: 'TRASH', junk: 'SPAM',
});
/** The pseudo-folder for every message except Spam and Trash (Gmail's own "All Mail"). */
export const ALL_MAIL = 'All Mail';
/** System labels shown as folders; the rest (UNREAD, CHAT, CATEGORY_*) are views, not places. */
const LISTED_SYSTEM: ReadonlySet<string> = new Set(['INBOX', 'SENT', 'DRAFT', 'SPAM', 'TRASH', 'STARRED', 'IMPORTANT']);
const LABEL_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const PAGE_TOKEN_RE = /^[A-Za-z0-9_-]{1,512}$/;
const GMAIL_ID_RE = /^[0-9a-f]{6,32}$/;
const META_HEADERS = ['From', 'To', 'Cc', 'Subject', 'Date', 'Message-ID', 'Content-Type'];
/** Folder name in mail_get: the first of these labels the message has, else All Mail. */
const LOCATION_ORDER = ['INBOX', 'SENT', 'DRAFT', 'SPAM', 'TRASH'];

const enc = encodeURIComponent;
const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);

interface Label { id: string; name: string; type: string }

function flagsOf(labelIds: readonly string[]): MailFlags {
  return { seen: !labelIds.includes('UNREAD'), flagged: labelIds.includes('STARRED'), answered: false, draft: labelIds.includes('DRAFT') };
}

function labelIdsOf(m: Record<string, unknown>): string[] {
  return Array.isArray(m.labelIds) ? m.labelIds.filter((x): x is string => typeof x === 'string') : [];
}

function internalIso(v: unknown): string | null {
  const n = Number(v);
  return Number.isSafeInteger(n) && n > 0 ? new Date(n).toISOString() : null;
}

function sizeEstimate(v: unknown): number | null {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null;
}

/** Gmail sends base64url, sometimes padded. */
function decodeGmailB64(s: unknown): Uint8Array | null {
  if (typeof s !== 'string') return null;
  try {
    return b64urlDecode(s.replace(/=+$/, ''));
  } catch {
    return null;
  }
}

function headerList(payload: unknown): { name: string; value: string }[] {
  if (!isObj(payload) || !Array.isArray(payload.headers)) return [];
  return payload.headers.filter(isObj).map((h) => ({ name: str(h.name) ?? '', value: str(h.value) ?? '' })).slice(0, 500);
}

/** The listing header block (CRLF-joined, values single-line) for parseHeaderFields. */
function headerBlock(headers: readonly { name: string; value: string }[]): Uint8Array {
  const lines = headers
    .filter((h) => /^[A-Za-z][A-Za-z0-9-]{0,40}$/.test(h.name))
    .map((h) => `${h.name}: ${h.value.replace(/[\r\n\u0000]+/g, ' ').slice(0, 8000)}`);
  return new TextEncoder().encode(lines.join('\r\n'));
}

interface WalkResult {
  html: { data: Uint8Array; charset: string | undefined } | null;
  text: { data: Uint8Array; charset: string | undefined } | null;
  attachments: { filename: string | null; mimeType: string; sizeBytes: number; inline: boolean }[];
}

/** format=full: the first text/html and text/plain body parts, and the attachment parts (bounded walk). */
function walkParts(payload: unknown): WalkResult {
  const out: WalkResult = { html: null, text: null, attachments: [] };
  let visited = 0;
  const visit = (part: unknown, depth: number): void => {
    if (!isObj(part) || depth > 20 || ++visited > 500) return;
    const mimeType = (str(part.mimeType) ?? '').toLowerCase();
    const filename = str(part.filename) ?? '';
    const body = isObj(part.body) ? part.body : {};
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

export function createGmailMailService(deps: AppDeps, sctx: ServiceContext): ReadMailService {
  const { cfg, log } = deps;
  const cid = sctx.correlationId;

  async function guarded<T>(op: string, fn: (api: LinkedApi) => Promise<T>): Promise<T> {
    if (cfg.effective['gmail.mail.read'] !== true) throw new BridgeError('disabled');
    try {
      return await fn(await openVault(deps, sctx, linkedAccountFor(cfg, 'gmail')));
    } catch (e) {
      if (e instanceof BridgeError) throw e;
      log.error('internal_error', { cid, reason: op, errName: errName(e) });
      throw new BridgeError('internal');
    }
  }

  async function labels(api: LinkedApi): Promise<Label[]> {
    const body = await api.getJson('/gmail/v1/users/me/labels');
    const out: Label[] = [];
    for (const l of Array.isArray(body.labels) ? body.labels : []) {
      if (!isObj(l) || typeof l.id !== 'string' || !LABEL_ID_RE.test(l.id) || typeof l.name !== 'string') continue;
      out.push({ id: l.id, name: l.name, type: str(l.type) ?? 'user' });
    }
    return out;
  }

  /** Folder argument → label id (null: All Mail) and display name. Unknown → not_found{field:'folder'}. */
  async function resolveFolder(api: LinkedApi, folder: string): Promise<{ labelId: string | null; name: string }> {
    const f = folder.trim();
    const role = f.toLowerCase();
    if (role === ALL_MAIL.toLowerCase() || role === 'all') return { labelId: null, name: ALL_MAIL };
    if (role === 'archive') {
      throw new BridgeError('not_found', { field: 'folder', hint: `Gmail has no archive folder: archived mail is in "${ALL_MAIL}" (without the INBOX label).` });
    }
    const roleLabel = (GMAIL_ROLE_LABELS as Record<string, string | undefined>)[role];
    if (roleLabel !== undefined) return { labelId: roleLabel, name: roleLabel };
    const all = await labels(api);
    const hit = all.find((l) => l.name === f) ?? all.find((l) => l.id === f) ?? all.find((l) => l.name.toLowerCase() === role);
    if (hit === undefined) throw new BridgeError('not_found', { field: 'folder' });
    return { labelId: hit.id, name: hit.name };
  }

  async function envelopeOf(api: LinkedApi, gid: string, folder: string, withSnippet: boolean): Promise<MailEnvelope | null> {
    const q = META_HEADERS.map((h) => `metadataHeaders=${enc(h)}`).join('&');
    const res = await api.get(`/gmail/v1/users/me/messages/${gid}?format=metadata&${q}`, { notFound: 'null' });
    if (res === null) return null;   // deleted between the listing and this fetch
    const m = parseJsonObject(res.bytes);
    if (!isObj(m)) return null;
    const ids = labelIdsOf(m);
    const headers = headerList(m.payload);
    const h = await parseHeaderFields(headerBlock(headers));
    const payloadType = isObj(m.payload) ? (str(m.payload.mimeType) ?? '').toLowerCase() : '';
    return {
      id: encodeGmailMessageId(gid),
      folder,
      date: h.date ?? internalIso(m.internalDate),
      from: capAddresses(h.from, LIST_ADDRESSES_MAX), to: capAddresses(h.to, LIST_ADDRESSES_MAX), cc: capAddresses(h.cc, LIST_ADDRESSES_MAX),
      subject: h.subject,
      snippet: withSnippet && typeof m.snippet === 'string' ? plainSnippet(unescapeHtmlText(m.snippet)) : null,
      flags: flagsOf(ids),
      sizeBytes: sizeEstimate(m.sizeEstimate) ?? 0,
      hasAttachments: payloadType === 'multipart/mixed' ? true : null,
    };
  }

  async function minimal(api: LinkedApi, gid: string): Promise<{ labelIds: string[]; size: number | null; date: string | null }> {
    const m = await api.getJson(`/gmail/v1/users/me/messages/${gid}?format=minimal`);
    return { labelIds: labelIdsOf(m), size: sizeEstimate(m.sizeEstimate), date: internalIso(m.internalDate) };
  }

  /** The raw message (format=raw) when it is at most fullParseMaxBytes; null when larger. */
  async function rawMessage(api: LinkedApi, gid: string): Promise<Uint8Array | null> {
    let body: Record<string, unknown>;
    try {
      body = await api.getJson(`/gmail/v1/users/me/messages/${gid}?format=raw`, { maxBytes: LIMITS.linkedRawMaxBytes });
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'too_large') return null;
      throw e;
    }
    const raw = decodeGmailB64(body.raw);
    if (raw === null) throw new BridgeError('upstream_unavailable', { reason: 'gmail_malformed' });
    return raw.byteLength > LIMITS.fullParseMaxBytes ? null : raw;
  }

  return {
    listFolders: () => guarded('mail_list_folders', async (api): Promise<MailFolder[]> => {
      const all = (await labels(api)).filter((l) => (l.type === 'system' ? LISTED_SYSTEM.has(l.id) : true));
      if (all.length > 1000) throw new BridgeError('too_large', { reason: 'too_many_folders', limit: 1000 });
      const roleOf = new Map<string, MailboxRole>(Object.entries(GMAIL_ROLE_LABELS).map(([r, id]) => [id!, r as MailboxRole]));
      const counted = all.slice(0, LIMITS.linkedFolderCountsMax);
      const counts = await mapLimit(counted, LIMITS.linkedConcurrency, async (l) => {
        if (sctx.deadlineAt - Date.now() < 5_000) return null;
        const res = await api.get(`/gmail/v1/users/me/labels/${enc(l.id)}`, { notFound: 'null' });
        if (res === null) return null;
        const b = parseJsonObject(res.bytes);
        if (!isObj(b)) return null;
        const n = (x: unknown): number | null => (typeof x === 'number' && Number.isInteger(x) && x >= 0 ? x : null);
        return { messages: n(b.messagesTotal), unseen: n(b.messagesUnread) };
      });
      const out: MailFolder[] = all.map((l, i) => ({
        name: l.name, role: roleOf.get(l.id) ?? null, messages: counts[i]?.messages ?? null, unseen: counts[i]?.unseen ?? null,
      }));
      out.push({ name: ALL_MAIL, role: null, messages: null, unseen: null });
      return out;
    }),

    search: (q: MailSearchQuery) => guarded('mail_search', async (api): Promise<Page<MailEnvelope>> => {
      const a = searchArgs(q);
      const qh = await queryHash(searchHashInput(a));
      let pageToken: string | null = null;
      const folder = await resolveFolder(api, a.folder);
      const ref = folder.labelId ?? '*';
      if (a.cursor !== undefined) {
        if (!ID_PATTERNS.cursor.test(a.cursor)) throw new BridgeError('invalid_input', { field: 'cursor' });
        const c = decodeCursor(a.cursor, 'gmail', qh);
        if (String(c.f) !== ref || !PAGE_TOKEN_RE.test(String(c.t))) throw new BridgeError('invalid_input', { field: 'cursor' });
        pageToken = String(c.t);
      }
      const terms: string[] = [];
      if (a.from !== undefined) terms.push(`from:${quoteTerm(a.from)}`);
      if (a.to !== undefined) terms.push(`to:${quoteTerm(a.to)}`);
      if (a.subject !== undefined) terms.push(`subject:${quoteTerm(a.subject)}`);
      if (a.text !== undefined) terms.push(quoteTerm(a.text));
      if (a.since !== undefined) terms.push(`after:${dateToEpochSec(a.since) - 1}`);
      if (a.before !== undefined) terms.push(`before:${dateToEpochSec(a.before)}`);
      if (a.unreadOnly) terms.push('is:unread');
      if (a.flaggedOnly) terms.push('is:starred');
      let path = `/gmail/v1/users/me/messages?maxResults=${a.limit}`;
      if (folder.labelId !== null) path += `&labelIds=${enc(folder.labelId)}`;
      if (terms.length > 0) path += `&q=${enc(terms.join(' '))}`;
      if (pageToken !== null) path += `&pageToken=${enc(pageToken)}`;
      const body = await api.getJson(path);
      const ids = (Array.isArray(body.messages) ? body.messages : [])
        .map((m) => (isObj(m) ? str(m.id) : null))
        .filter((id): id is string => id !== null && GMAIL_ID_RE.test(id))
        .slice(0, a.limit);
      const envs = await mapLimit(ids, LIMITS.linkedConcurrency, (gid) => envelopeOf(api, gid, folder.name, a.includeSnippets));
      const next = str(body.nextPageToken);
      return {
        items: envs.filter((e): e is MailEnvelope => e !== null),
        nextCursor: next !== null && PAGE_TOKEN_RE.test(next) ? encodeCursor({ k: 'gmail', q: qh, f: ref, t: next }) : null,
      };
    }),

    get: (id: string, o: { maxChars: number }) => guarded('mail_get', async (api): Promise<MailMessage> => {
      const gid = decodeGmailMessageId(id);
      const maxChars = maxCharsArg(o);
      const meta = await minimal(api, gid);
      const folder = LOCATION_ORDER.find((l) => meta.labelIds.includes(l)) ?? ALL_MAIL;
      const common = { id: encodeGmailMessageId(gid), folder, dateFallback: meta.date, flags: flagsOf(meta.labelIds) };
      const raw = meta.size === null || isFullParse(meta.size) ? await rawMessage(api, gid) : null;
      if (raw !== null) {
        return messageFromParsed(await parseMessage(raw, { sizeBytes: raw.byteLength, maxChars }), { ...common, sizeBytes: meta.size ?? raw.byteLength });
      }
      // Large message: headers and one text part from format=full; attachments listed, not readable.
      const full = await api.getJson(`/gmail/v1/users/me/messages/${gid}?format=full`, { maxBytes: LIMITS.linkedRawMaxBytes });
      const parts = walkParts(full.payload);
      const pick = parts.html !== null ? { kind: 'html' as const, p: parts.html } : parts.text !== null ? { kind: 'text' as const, p: parts.text } : null;
      const p = await synthesizeAndParse({
        headers: headerList(full.payload),
        body: pick === null ? null : { kind: pick.kind, content: decodeCharset(pick.p.data, pick.p.charset) },
        attachments: parts.attachments,
        maxChars,
      });
      return messageFromParsed(p, { ...common, sizeBytes: meta.size ?? 0 });
    }),

    getAttachment: (id: string, index: number, o: { maxChars: number }) => guarded('mail_get_attachment', async (api): Promise<AttachmentContent> => {
      const gid = decodeGmailMessageId(id);
      const idx = intArg(index, 'index', 0, 99);
      const maxChars = maxCharsArg(o);
      const meta = await minimal(api, gid);
      if (meta.size !== null && !isFullParse(meta.size)) throw new BridgeError('too_large', { limit: LIMITS.fullParseMaxBytes });
      const raw = await rawMessage(api, gid);
      if (raw === null) throw new BridgeError('too_large', { limit: LIMITS.fullParseMaxBytes });
      return extractAttachment(raw, idx, { sizeBytes: raw.byteLength, maxChars });
    }),
  };
}
