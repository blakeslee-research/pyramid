// FROZEN ORACLE - NEVER EDIT THIS FILE.
//
// What it is: a byte copy of src/linked/graph.ts as it was at commit 20dd784, the last version of the Microsoft 365 (Graph)
// mail service before it became a facade over the linked connector. Only the relative import specifiers differ from that
// file (so it resolves from test/oracle/); every other byte below the end marker is the original.
// test/unit/oracle/linked-heads.test.ts pins it: it strips this header, undoes the specifier change, and compares the result
// with the sha256 of `git show 20dd784:src/linked/graph.ts`; any edit to the body fails it.
//
// What it is for: the 'today' side of the linked comparison tests. They drive this service and the facade (src/linked/graph.ts)
// through identical fake-provider worlds and compare everything observable; the connector and presenter tests compare the new
// code against it too. It is test code: nothing under src/ may import it (the pin test checks that no file under src/ imports
// anything under test/).
//
// When it goes: delete it together with those comparison tests when the tool-surface phase replaces the legacy tool
// behaviour this copy defines.
// ===== end of the oracle header; below: src/linked/graph.ts at 20dd784, byte for byte except relative import specifiers =====
// Microsoft 365 mail through Microsoft Graph v1.0, read-only (DESIGN §14.5). Every request is a GET under /v1.0/me
// (egress refuses anything else). Message bodies are fetched as raw MIME (/$value) and parsed exactly like iCloud mail;
// messages over LIMITS.fullParseMaxBytes are rebuilt from their headers and body only (common.ts synthesizeAndParse).
import { untrusted } from '../../src/core/content';
import type { AppDeps, ServiceContext } from '../../src/core/context';
import { BridgeError } from '../../src/core/errors';
import { decodeCursor, decodeM365MessageId, encodeCursor, encodeM365MessageId, ID_PATTERNS, queryHash } from '../../src/core/ids';
import { LIMITS } from '../../src/core/limits';
import type {
  AttachmentContent, EmailAddress, MailEnvelope, MailFolder, MailFlags, MailMessage, MailSearchQuery, Page, ReadMailService,
} from '../../src/core/services';
import type { MailboxRole } from '../../src/core/config';
import { HEADER_VALUE_MAX, sanitizeHeaderValue } from '../../src/protocols/mime/headers';
import { extractAttachment, isFullParse, parseMessage } from '../../src/protocols/mime/parse';
import { linkedAccountFor, openVault, parseJsonObject, type LinkedApi } from '../../src/gateway/oauth/access';
import {
  capAddresses, errName, intArg, LIST_ADDRESSES_MAX, maxCharsArg, messageFromParsed, plainSnippet, searchArgs, searchHashInput,
  structuredAddress, synthesizeAndParse, type SearchArgs,
} from '../../src/protocols/mailrest/common';

/** Graph's well-known folder names for the bridge's roles. */
export const GRAPH_ROLE_FOLDERS: Readonly<Record<MailboxRole, string>> = Object.freeze({
  inbox: 'inbox', sent: 'sentitems', drafts: 'drafts', trash: 'deleteditems', junk: 'junkemail', archive: 'archive',
});
const ROLES = Object.keys(GRAPH_ROLE_FOLDERS) as MailboxRole[];
/** Most folders listed, and most folder-listing requests per call. */
export const GRAPH_FOLDERS_MAX = 1_000;
const GRAPH_FOLDER_REQUESTS_MAX = 60;
const FOLDER_DEPTH_MAX = 6;
/** PidTagMessageSize: the message size in bytes (Graph has no size property of its own). */
const SIZE_PROP = "Integer 0x0E08";
const SIZE_EXPAND = `$expand=singleValueExtendedProperties(${encodeURIComponent(`$filter=id eq '${SIZE_PROP}'`)})`;
const LIST_SELECT = '$select=id,receivedDateTime,from,toRecipients,ccRecipients,subject,bodyPreview,isRead,isDraft,flag,hasAttachments';
const FOLDER_SELECT = '$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount';
const SKIPTOKEN_RE = /^st:[A-Za-z0-9._~%+/=!*'(),-]{1,4000}$/;
const SKIP_RE = /^sk:[1-9]\d{0,5}$/;
/** A folder reference in a cursor: a well-known name or a folder id. */
const FOLDER_REF_RE = /^(?:wk:[a-z]{4,12}|id:[!-~]{1,512})$/;

const enc = encodeURIComponent;
const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);

interface GraphFolder { id: string; displayName: string; total: number | null; unread: number | null; children: number }

function folderOf(v: unknown): GraphFolder | null {
  if (!isObj(v) || typeof v.id !== 'string' || typeof v.displayName !== 'string') return null;
  const n = (x: unknown): number | null => (typeof x === 'number' && Number.isInteger(x) && x >= 0 ? x : null);
  return { id: v.id, displayName: v.displayName, total: n(v.totalItemCount), unread: n(v.unreadItemCount), children: n(v.childFolderCount) ?? 0 };
}

/** The path (with query) of an @odata.nextLink, if it stays on Graph; null otherwise. */
function nextPath(link: unknown): string | null {
  if (typeof link !== 'string') return null;
  try {
    const u = new URL(link);
    return u.protocol === 'https:' && u.hostname === 'graph.microsoft.com' ? u.pathname + u.search : null;
  } catch {
    return null;
  }
}

/** The page token of an @odata.nextLink: 'st:<$skiptoken>' or 'sk:<$skip>'. */
function pageTokenOf(link: unknown): string | null {
  const p = nextPath(link);
  if (p === null) return null;
  const q = new URL(`https://x${p}`).searchParams;
  const st = q.get('$skiptoken');
  if (st !== null) {
    const t = `st:${enc(st)}`;
    return SKIPTOKEN_RE.test(t) ? t : null;
  }
  const sk = q.get('$skip');
  return sk !== null && SKIP_RE.test(`sk:${sk}`) ? `sk:${sk}` : null;
}

function sizeOf(m: Record<string, unknown>): number | null {
  const props = m.singleValueExtendedProperties;
  if (!Array.isArray(props)) return null;
  for (const p of props) {
    // Graph echoes the id normalized ('Integer 0xe08'), so compare by value, not by spelling.
    if (isObj(p) && typeof p.id === 'string' && /^integer\s+0x0*e08$/i.test(p.id.trim())) {
      const n = Number(p.value);
      return Number.isSafeInteger(n) && n >= 0 ? n : null;
    }
  }
  return null;
}

function flagsOf(m: Record<string, unknown>): MailFlags {
  const flag = isObj(m.flag) ? m.flag.flagStatus : null;
  return { seen: m.isRead === true, flagged: flag === 'flagged', answered: false, draft: m.isDraft === true };
}

function recipient(v: unknown): EmailAddress | null {
  const e = isObj(v) && isObj(v.emailAddress) ? v.emailAddress : null;
  return e === null ? null : structuredAddress(e.name, e.address);
}

function recipients(v: unknown, max: number): EmailAddress[] {
  if (!Array.isArray(v)) return [];
  return capAddresses(v.map(recipient).filter((a): a is EmailAddress => a !== null), max);
}

function isoOrNull(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}

/** Search terms as KQL words, one property prefix per word (no quoting needed; characters KQL treats specially dropped). */
function kqlWords(prefix: string, v: string): string[] {
  return v.replace(/[^\p{L}\p{N}@._+-]+/gu, ' ').trim().split(' ').filter((w) => w.length > 0).slice(0, 20).map((w) => `${prefix}${w}`);
}

export function createGraphMailService(deps: AppDeps, sctx: ServiceContext): ReadMailService {
  const { cfg, log } = deps;
  const cid = sctx.correlationId;

  async function guarded<T>(op: string, fn: (api: LinkedApi) => Promise<T>): Promise<T> {
    if (cfg.effective['m365.mail.read'] !== true) throw new BridgeError('disabled');
    try {
      return await fn(await openVault(deps, sctx, linkedAccountFor(cfg, 'm365')));
    } catch (e) {
      if (e instanceof BridgeError) throw e;
      log.error('internal_error', { cid, reason: op, errName: errName(e) });
      throw new BridgeError('internal');
    }
  }

  /** Every folder (breadth first) with its path name, bounded by GRAPH_FOLDERS_MAX and the request budget. */
  async function allFolders(api: LinkedApi): Promise<{ folder: GraphFolder; path: string }[]> {
    const out: { folder: GraphFolder; path: string }[] = [];
    let requests = 0;
    const listLevel = async (base: string, prefix: string): Promise<{ folder: GraphFolder; path: string }[]> => {
      const level: { folder: GraphFolder; path: string }[] = [];
      let path: string | null = `${base}?${FOLDER_SELECT}&$top=100`;
      while (path !== null) {
        if (++requests > GRAPH_FOLDER_REQUESTS_MAX) throw new BridgeError('too_large', { reason: 'too_many_folders', limit: GRAPH_FOLDERS_MAX });
        const body = await api.getJson(path);
        for (const v of Array.isArray(body.value) ? body.value : []) {
          const f = folderOf(v);
          if (f !== null) level.push({ folder: f, path: prefix === '' ? f.displayName : `${prefix}/${f.displayName}` });
        }
        if (out.length + level.length > GRAPH_FOLDERS_MAX) throw new BridgeError('too_large', { reason: 'too_many_folders', limit: GRAPH_FOLDERS_MAX });
        path = nextPath(body['@odata.nextLink']);
      }
      return level;
    };
    let frontier = await listLevel('/v1.0/me/mailFolders', '');
    for (let depth = 0; frontier.length > 0 && depth < FOLDER_DEPTH_MAX; depth++) {
      out.push(...frontier);
      const next: { folder: GraphFolder; path: string }[] = [];
      for (const f of frontier) {
        if (f.folder.children > 0) next.push(...await listLevel(`/v1.0/me/mailFolders/${enc(f.folder.id)}/childFolders`, f.path));
      }
      frontier = next;
    }
    return out;
  }

  /** The id and display name of a well-known folder, or null when the mailbox has none. */
  async function wellKnown(api: LinkedApi, role: MailboxRole): Promise<{ id: string; displayName: string } | null> {
    const res = await api.get(`/v1.0/me/mailFolders/${GRAPH_ROLE_FOLDERS[role]}?$select=id,displayName`, { notFound: 'null' });
    if (res === null) return null;
    const f = folderOf(parseJsonObject(res.bytes));
    return f === null ? null : { id: f.id, displayName: f.displayName };
  }

  /** Folder argument → its reference ('wk:<name>' or 'id:<id>') and display name. Unknown → not_found{field:'folder'}. */
  async function resolveFolder(api: LinkedApi, folder: string): Promise<{ ref: string; name: string; urlPart: string }> {
    const role = folder.trim().toLowerCase();
    if ((ROLES as string[]).includes(role)) {
      const wk = await wellKnown(api, role as MailboxRole);
      if (wk === null) throw new BridgeError('not_found', { field: 'folder' });
      return { ref: `wk:${GRAPH_ROLE_FOLDERS[role as MailboxRole]}`, name: wk.displayName, urlPart: GRAPH_ROLE_FOLDERS[role as MailboxRole] };
    }
    const all = await allFolders(api);
    const hit = all.find((f) => f.path === folder) ?? all.find((f) => f.path.toLowerCase() === folder.toLowerCase());
    if (hit === undefined) throw new BridgeError('not_found', { field: 'folder' });
    return { ref: `id:${hit.folder.id}`, name: hit.path, urlPart: enc(hit.folder.id) };
  }

  function envelopeOf(m: Record<string, unknown>, folder: string, withSnippet: boolean): MailEnvelope | null {
    const gid = str(m.id);
    if (gid === null || !/^[!-~]{1,512}$/.test(gid)) return null;
    const from = recipient(m.from);
    return {
      id: encodeM365MessageId(gid),
      folder,
      date: isoOrNull(m.receivedDateTime),
      from: from === null ? [] : [from],
      to: recipients(m.toRecipients, LIST_ADDRESSES_MAX),
      cc: recipients(m.ccRecipients, LIST_ADDRESSES_MAX),
      subject: untrusted(sanitizeHeaderValue(str(m.subject) ?? ''), HEADER_VALUE_MAX),
      snippet: withSnippet ? plainSnippet(m.bodyPreview) : null,
      flags: flagsOf(m),
      sizeBytes: sizeOf(m) ?? 0,
      hasAttachments: typeof m.hasAttachments === 'boolean' ? m.hasAttachments : null,
    };
  }

  /** The listing URL of one page, by filter (no text terms) or by KQL search (text terms; no server-side order). */
  function searchPath(urlPart: string, a: SearchArgs, pageToken: string | null): { path: string; clientFilter: boolean } {
    const base = `/v1.0/me/mailFolders/${urlPart}/messages?${LIST_SELECT}&${SIZE_EXPAND}&$top=${a.limit}`;
    const page = pageToken === null ? '' : pageToken.startsWith('st:') ? `&$skiptoken=${pageToken.slice(3)}` : `&$skip=${pageToken.slice(3)}`;
    const words = [
      ...kqlWords('from:', a.from ?? ''), ...kqlWords('to:', a.to ?? ''), ...kqlWords('subject:', a.subject ?? ''), ...kqlWords('', a.text ?? ''),
    ];
    if (words.length > 0) {
      if (a.since !== undefined) words.push(`received>=${a.since}`);
      if (a.before !== undefined) words.push(`received<${a.before}`);
      return { path: `${base}&$search=${enc(`"${words.join(' ')}"`)}${page}`, clientFilter: a.unreadOnly || a.flaggedOnly };
    }
    // Graph requires the $orderby property to lead the $filter.
    const f = [`receivedDateTime ge ${a.since !== undefined ? `${a.since}T00:00:00Z` : '1900-01-01T00:00:00Z'}`];
    if (a.before !== undefined) f.push(`receivedDateTime lt ${a.before}T00:00:00Z`);
    if (a.unreadOnly) f.push('isRead eq false');
    if (a.flaggedOnly) f.push("flag/flagStatus eq 'flagged'");
    return { path: `${base}&$filter=${enc(f.join(' and '))}&$orderby=${enc('receivedDateTime desc')}${page}`, clientFilter: false };
  }

  async function messageMeta(api: LinkedApi, gid: string): Promise<{ m: Record<string, unknown>; size: number | null; folder: string }> {
    const m = await api.getJson(`/v1.0/me/messages/${enc(gid)}?$select=id,parentFolderId,receivedDateTime,isRead,isDraft,flag&${SIZE_EXPAND}`);
    let folder = 'Unknown folder';
    const parent = str(m.parentFolderId);
    if (parent !== null && /^[!-~]{1,512}$/.test(parent)) {
      try {
        const f = await api.getJson(`/v1.0/me/mailFolders/${enc(parent)}?$select=displayName`);
        if (typeof f.displayName === 'string') folder = sanitizeHeaderValue(f.displayName).slice(0, 200) || folder;
      } catch (e) {
        if (!(e instanceof BridgeError) || e.code !== 'not_found') throw e;
      }
    }
    return { m, size: sizeOf(m), folder };
  }

  /** Raw MIME of a message ≤ fullParseMaxBytes; null when it turns out larger (the size property can be missing). */
  async function rawMessage(api: LinkedApi, gid: string): Promise<Uint8Array | null> {
    try {
      const res = await api.get(`/v1.0/me/messages/${enc(gid)}/$value`, { maxBytes: LIMITS.fullParseMaxBytes });
      return res === null ? null : res.bytes;
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'too_large') return null;
      throw e;
    }
  }

  return {
    listFolders: () => guarded('mail_list_folders', async (api): Promise<MailFolder[]> => {
      const [all, roles] = await Promise.all([
        allFolders(api),
        Promise.all(ROLES.map(async (r) => [r, await wellKnown(api, r)] as const)),
      ]);
      const roleOf = new Map<string, MailboxRole>();
      for (const [r, wk] of roles) if (wk !== null) roleOf.set(wk.id, r);
      return all.map(({ folder, path }) => ({ name: path, role: roleOf.get(folder.id) ?? null, messages: folder.total, unseen: folder.unread }));
    }),

    search: (q: MailSearchQuery) => guarded('mail_search', async (api): Promise<Page<MailEnvelope>> => {
      const a = searchArgs(q);
      const qh = await queryHash(searchHashInput(a));
      let cursor: { f: string; t: string } | null = null;
      if (a.cursor !== undefined) {
        if (!ID_PATTERNS.cursor.test(a.cursor)) throw new BridgeError('invalid_input', { field: 'cursor' });
        const c = decodeCursor(a.cursor, 'graph', qh);
        const t = String(c.t);
        if (!FOLDER_REF_RE.test(String(c.f)) || !(SKIPTOKEN_RE.test(t) || SKIP_RE.test(t))) throw new BridgeError('invalid_input', { field: 'cursor' });
        cursor = { f: String(c.f), t };
      }
      const folder = await resolveFolder(api, a.folder);
      if (cursor !== null && cursor.f !== folder.ref) throw new BridgeError('invalid_input', { field: 'cursor' });
      const { path, clientFilter } = searchPath(folder.urlPart, a, cursor?.t ?? null);
      const body = await api.getJson(path);
      const items: MailEnvelope[] = [];
      for (const v of Array.isArray(body.value) ? body.value : []) {
        if (!isObj(v)) continue;
        const env = envelopeOf(v, folder.name, a.includeSnippets);
        if (env === null) continue;
        if (clientFilter && ((a.unreadOnly && env.flags.seen) || (a.flaggedOnly && !env.flags.flagged))) continue;
        items.push(env);
        if (items.length >= a.limit) break;
      }
      const token = pageTokenOf(body['@odata.nextLink']);
      return { items, nextCursor: token === null ? null : encodeCursor({ k: 'graph', q: qh, f: folder.ref, t: token }) };
    }),

    get: (id: string, o: { maxChars: number }) => guarded('mail_get', async (api): Promise<MailMessage> => {
      const gid = decodeM365MessageId(id);
      const maxChars = maxCharsArg(o);
      const meta = await messageMeta(api, gid);
      const common = { id: encodeM365MessageId(gid), folder: meta.folder, dateFallback: isoOrNull(meta.m.receivedDateTime), flags: flagsOf(meta.m) };
      const raw = meta.size === null || isFullParse(meta.size) ? await rawMessage(api, gid) : null;
      if (raw !== null) {
        const sizeBytes = meta.size ?? raw.byteLength;
        return messageFromParsed(await parseMessage(raw, { sizeBytes, maxChars }), { ...common, sizeBytes });
      }
      // Large message: headers and body from the structured form; attachments listed, not readable.
      const full = await api.getJson(`/v1.0/me/messages/${enc(gid)}?$select=internetMessageHeaders,subject,from,toRecipients,ccRecipients,bccRecipients,replyTo,internetMessageId,receivedDateTime,body`);
      const atts = await api.getJson(`/v1.0/me/messages/${enc(gid)}/attachments?$select=name,contentType,size,isInline&$top=100`);
      const headers = Array.isArray(full.internetMessageHeaders)
        ? full.internetMessageHeaders.filter(isObj).map((h) => ({ name: str(h.name) ?? '', value: str(h.value) ?? '' }))
        : [];
      if (headers.length === 0) {
        // No transport headers (e.g. a message never sent through the internet): rebuild the essential ones.
        const addr = (list: EmailAddress[]): string => list.map((x) => (x.name === null ? x.address : `"${x.name.replace(/["\\]/g, '')}" <${x.address}>`)).join(', ');
        const from = recipient(full.from);
        headers.push(
          { name: 'From', value: from === null ? '' : addr([from]) },
          { name: 'To', value: addr(recipients(full.toRecipients, 200)) },
          { name: 'Cc', value: addr(recipients(full.ccRecipients, 200)) },
          { name: 'Bcc', value: addr(recipients(full.bccRecipients, 200)) },
          { name: 'Reply-To', value: addr(recipients(full.replyTo, 200)) },
          { name: 'Subject', value: str(full.subject) ?? '' },
          { name: 'Message-ID', value: str(full.internetMessageId) ?? '' },
          { name: 'Date', value: isoOrNull(full.receivedDateTime) === null ? '' : new Date(isoOrNull(full.receivedDateTime)!).toUTCString() },
        );
      }
      const b = isObj(full.body) ? full.body : null;
      const p = await synthesizeAndParse({
        headers,
        body: b !== null && typeof b.content === 'string' ? { kind: b.contentType === 'html' ? 'html' : 'text', content: b.content } : null,
        attachments: (Array.isArray(atts.value) ? atts.value : []).filter(isObj).map((x) => ({
          filename: str(x.name), mimeType: str(x.contentType) ?? 'application/octet-stream',
          sizeBytes: typeof x.size === 'number' ? x.size : 0, inline: x.isInline === true,
        })),
        maxChars,
      });
      return messageFromParsed(p, { ...common, sizeBytes: meta.size ?? 0 });
    }),

    getAttachment: (id: string, index: number, o: { maxChars: number }) => guarded('mail_get_attachment', async (api): Promise<AttachmentContent> => {
      const gid = decodeM365MessageId(id);
      const idx = intArg(index, 'index', 0, 99);
      const maxChars = maxCharsArg(o);
      const meta = await messageMeta(api, gid);
      // As for iCloud: attachments of messages over 4 MiB are not read at all.
      if (meta.size !== null && !isFullParse(meta.size)) throw new BridgeError('too_large', { limit: LIMITS.fullParseMaxBytes });
      const raw = await rawMessage(api, gid);
      if (raw === null) throw new BridgeError('too_large', { limit: LIMITS.fullParseMaxBytes });
      return extractAttachment(raw, idx, { sizeBytes: meta.size ?? raw.byteLength, maxChars });
    }),
  };
}
