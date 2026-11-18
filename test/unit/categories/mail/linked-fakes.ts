// Test helpers for the linked mail operations and presenters (src/categories/mail/ops/linked-*.ts, present/{graph,gmail}.ts):
//  - a provider WORLD: one routing function answering every Graph or Gmail request a scenario needs (status, JSON or raw
//    bytes, headers). The same world answers the frozen oracle (test/oracle/linked-*-head.ts, today's services) through
//    FakeLinked and the REAL vault and egress, and the fake connectors below;
//  - fake CHECKED connectors: what a correct graph-mail / gmail-mail connector returns for the same world, built exactly
//    as the real connectors map the provider JSON onto the mail data model (C§21.3), issuing the same requests
//    as today's code (test-local transcriptions of today's private helpers), and every result parsed by the method's REAL
//    output schema (MAIL_CONNECTOR_METHODS), so a fake cannot hand the operation anything a real connector could not.
//    Errors: today's status rule through the kit's linkedStatusError (absent sites and swallow sites as in the walks).
import { MAIL_CONNECTOR_METHODS } from '../../../../src/categories/mail/module';
import type { MailConnector, MailContainerDto, MailContainerRef, MailFetchOptions, MailPageRequest, MailQuery } from '../../../../src/categories/mail/dto';
import { gmailMailImpl } from '../../../../src/connectors/gmail-mail/index';
import { gmailMail } from '../../../../src/connectors/gmail-mail/manifest';
import { createGraphMail } from '../../../../src/connectors/graph-mail/index';
import { graphMail } from '../../../../src/connectors/graph-mail/manifest';
import { b64urlDecode } from '../../../../src/core/crypto';
import { BridgeError } from '../../../../src/core/errors';
import { LIMITS } from '../../../../src/core/limits';
import type { Checked } from '../../../../src/gateway/contract';
import { linkedStatusError } from '../../../../src/gateway/kit';
import { dateToEpochSec, mapLimit, quoteTerm } from '../../../../src/protocols/mailrest/common';
import { decodeCharset, isFullParse } from '../../../../src/protocols/mime/parse';
import type { FakeLinked } from '../../../fakes/fake-linked';
import { bearerResponse, fakeBearer } from '../../../kit/fake-bearer';

// =====================================================================================================================
// Worlds

/** One provider answer. `json` is serialized; `body` is sent as is (raw MIME, or malformed JSON text). */
export interface Reply { readonly status?: number; readonly json?: unknown; readonly body?: string | Uint8Array; readonly headers?: Record<string, string> }
export type World = (url: URL) => Reply;

export const NOT_FOUND: Reply = Object.freeze({ status: 404, json: { error: { code: 'ErrorItemNotFound' } } });

/** A Graph mailbox: folder levels as pages (key '' = the root; a folder id = its children; page i > 0 is asked for with
 *  `$skiptoken=p<i>`, which the previous page's nextLink carries), well-known folders by name, folder reads by id, the
 *  messages listing, and per message its meta, structured (`full`), attachments and raw answers. Absent → 404. */
export interface GraphSpec {
  readonly levels?: Readonly<Record<string, readonly Reply[]>>;
  readonly wk?: Readonly<Record<string, Reply>>;
  readonly folders?: Readonly<Record<string, Reply>>;
  readonly list?: (url: URL, urlPart: string) => Reply;
  readonly messages?: Readonly<Record<string, { readonly meta?: Reply; readonly full?: Reply; readonly atts?: Reply; readonly raw?: Reply }>>;
}

/** One folder-listing page of `id` ('' = root), with the nextLink to page `i + 1` when `more`. */
export function folderPage(id: string, i: number, value: unknown[], more: boolean): Reply {
  const base = id === '' ? 'https://graph.microsoft.com/v1.0/me/mailFolders' : `https://graph.microsoft.com/v1.0/me/mailFolders/${encodeURIComponent(id)}/childFolders`;
  return { json: more ? { value, '@odata.nextLink': `${base}?$skiptoken=p${i + 1}` } : { value } };
}

/** Pages of a level from its folder arrays (one array per page). */
export function folderPages(id: string, pages: unknown[][]): Reply[] {
  return pages.map((v, i) => folderPage(id, i, v, i < pages.length - 1));
}

export function graphWorld(s: GraphSpec): World {
  const level = (id: string, p: URLSearchParams): Reply => {
    const pages = s.levels?.[id];
    if (pages === undefined) return NOT_FOUND;
    const t = p.get('$skiptoken');
    return pages[t === null ? 0 : Number(t.slice(1))] ?? NOT_FOUND;
  };
  return (url) => {
    const segs = url.pathname.split('/').slice(3);
    const p = url.searchParams;
    if (segs[0] === 'mailFolders') {
      if (segs.length === 1) return level('', p);
      const id = decodeURIComponent(segs[1]!);
      if (segs.length === 3 && segs[2] === 'childFolders') return level(id, p);
      if (segs.length === 3 && segs[2] === 'messages') return s.list?.(url, segs[1]!) ?? NOT_FOUND;
      if (segs.length === 2) return (p.get('$select') === 'id,displayName' ? s.wk?.[id] : s.folders?.[id]) ?? NOT_FOUND;
      return NOT_FOUND;
    }
    if (segs[0] === 'messages' && segs.length >= 2) {
      const m = s.messages?.[decodeURIComponent(segs[1]!)];
      if (m === undefined) return NOT_FOUND;
      if (segs[2] === '$value') return m.raw ?? NOT_FOUND;
      if (segs[2] === 'attachments') return m.atts ?? NOT_FOUND;
      return ((p.get('$select') ?? '').includes('body') ? m.full : m.meta) ?? NOT_FOUND;
    }
    return NOT_FOUND;
  };
}

/** A Gmail mailbox: the labels answer, per-label counts, the messages listing, and per message its answer by format. */
export interface GmailSpec {
  readonly labels?: Reply;
  readonly counts?: Readonly<Record<string, Reply>>;
  readonly list?: (url: URL) => Reply;
  readonly messages?: Readonly<Record<string, Partial<Record<'metadata' | 'minimal' | 'raw' | 'full', Reply>>>>;
}

export function gmailWorld(s: GmailSpec): World {
  return (url) => {
    const segs = url.pathname.split('/').slice(5);
    if (segs[0] === 'labels') {
      if (segs.length === 1) return s.labels ?? NOT_FOUND;
      return s.counts?.[decodeURIComponent(segs[1]!)] ?? NOT_FOUND;
    }
    if (segs[0] === 'messages') {
      if (segs.length === 1) return s.list?.(url) ?? NOT_FOUND;
      const format = url.searchParams.get('format') as 'metadata' | 'minimal' | 'raw' | 'full' | null;
      return (format === null ? undefined : s.messages?.[segs[1]!]?.[format]) ?? NOT_FOUND;
    }
    return NOT_FOUND;
  };
}

function replyBytes(r: Reply): Uint8Array {
  if (r.body !== undefined) return typeof r.body === 'string' ? new TextEncoder().encode(r.body) : r.body;
  return new TextEncoder().encode(JSON.stringify(r.json ?? null));
}

/** Registers `world` on FakeLinked for every API path of `host` (the identity endpoints stay FakeLinked's). */
export function serveWorld(fake: FakeLinked, host: 'graph.microsoft.com' | 'gmail.googleapis.com', world: World): void {
  fake.route(host, /^\/(?:v1\.0\/me|gmail\/v1\/users\/me)\/.+/, (r) => {
    const reply = world(r.url);
    const headers: Record<string, string> = { ...(reply.json !== undefined && reply.body === undefined ? { 'Content-Type': 'application/json' } : {}), ...reply.headers };
    return new Response(replyBytes(reply), { status: reply.status ?? 200, headers });
  });
}

// =====================================================================================================================
// The fake checked connector shell

export type ReadMethod = 'listContainers' | 'resolveContainer' | 'search' | 'fetchMessage';
export interface FakeLinkedConnector {
  readonly conn: Checked<MailConnector>;
  /** Every connector call, in order, with a clone of its arguments. */
  readonly calls: { readonly method: ReadMethod; readonly args: unknown }[];
  /** Every request path (pathname + search) the fake issued, in order. */
  readonly requests: string[];
}

interface Impl {
  listContainers(o?: unknown): Promise<unknown>;
  resolveContainer(ref: MailContainerRef): Promise<unknown>;
  search(q: MailQuery, page: MailPageRequest): Promise<unknown>;
  fetchMessage(id: string, o: MailFetchOptions): Promise<unknown>;
}

function checkedOf(impl: Impl, calls: FakeLinkedConnector['calls']): Checked<MailConnector> {
  const wrap = (name: ReadMethod) => async (...args: unknown[]): Promise<unknown> => {
    calls.push({ method: name, args: structuredClone(args) });
    const out = await (impl[name] as (...a: unknown[]) => Promise<unknown>)(...args);
    return MAIL_CONNECTOR_METHODS[name].output.parse(out);
  };
  return Object.freeze({
    listContainers: wrap('listContainers'), resolveContainer: wrap('resolveContainer'), search: wrap('search'), fetchMessage: wrap('fetchMessage'),
  }) as unknown as Checked<MailConnector>;
}

/**
 * The REAL connector (src/connectors/graph-mail, src/connectors/gmail-mail) over the test kit's bearer handles (the real
 * handles and the real compiled checker), answering from `world`, with every result parsed by the method's real schema as
 * the checked connector does. A second, independent source of the model data for the same provider answers.
 */
export function realConnector(provider: 'graph' | 'gmail', world: World): FakeLinkedConnector {
  const host = provider === 'graph' ? 'graph.microsoft.com' : 'gmail.googleapis.com';
  const requests: string[] = [];
  const f = fakeBearer(provider === 'graph' ? graphMail : gmailMail, (path) => {
    requests.push(path);
    const r = world(new URL(`https://${host}${path}`));
    return bearerResponse(r.status ?? 200, replyBytes(r), r.headers ?? {});
  });
  const conn = provider === 'graph' ? createGraphMail(f.handles) : gmailMailImpl().create(f.handles);
  const calls: FakeLinkedConnector['calls'] = [];
  return { conn: checkedOf(conn as unknown as Impl, calls), calls, requests };
}

const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);
const enc = encodeURIComponent;

/** Today's parseJsonObject: non-fatal UTF-8, a non-array object or null. */
function parseJsonObject(bytes: Uint8Array): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(new TextDecoder('utf-8').decode(bytes));
    return isObj(v) ? v : null;
  } catch {
    return null;
  }
}

/** Requests against a world with today's vault semantics: the final status, then today's status rule. */
function requester(host: string, world: World, requests: string[], p: 'm365' | 'gmail') {
  const malformed = p === 'm365' ? 'graph_malformed' : 'gmail_malformed';
  const raw = (path: string, maxBytes: number): { status: number; bytes: Uint8Array; retryAfter: string | null } => {
    requests.push(path);
    const r = world(new URL(`https://${host}${path}`));
    const bytes = replyBytes(r);
    // The egress caps the answer with the route's limit: too_large{<target>_response}.
    if (bytes.byteLength > maxBytes) throw new BridgeError('too_large', { reason: p === 'm365' ? 'graph_response' : 'gmail_response' });
    const ra = Object.entries(r.headers ?? {}).find(([k]) => k.toLowerCase() === 'retry-after')?.[1] ?? null;
    return { status: r.status ?? 200, bytes, retryAfter: ra };
  };
  /** api.get: 2xx bytes; 404/410 null at an absent site; otherwise the status error. */
  const get = (path: string, o: { maxBytes?: number; absent?: boolean } = {}): Uint8Array | null => {
    const r = raw(path, o.maxBytes ?? LIMITS.linkedJsonMaxBytes);
    if (r.status >= 200 && r.status < 300) return r.bytes;
    if (o.absent === true && (r.status === 404 || r.status === 410)) return null;
    throw linkedStatusError(p, r.status, r.retryAfter);
  };
  const getJson = (path: string, maxBytes?: number): Record<string, unknown> => {
    const b = parseJsonObject(get(path, { maxBytes })!);
    if (b === null) throw new BridgeError('upstream_unavailable', { reason: malformed });
    return b;
  };
  return { get, getJson };
}

/** synthesizeAndParse's keep-set (src/protocols/mailrest/common.ts SYNTH_HEADERS); tied to the others by
 *  test/unit/protocols/mailrest-common.test.ts. */
export const KEEP = new Set([
  'from', 'to', 'cc', 'bcc', 'reply-to', 'subject', 'date', 'message-id', 'in-reply-to', 'references',
  'list-unsubscribe', 'list-unsubscribe-post',
]);
function keepSet(headers: readonly { name: string; value: string }[]): { name: string; value: string }[] {
  return headers.filter((h) => KEEP.has(h.name.toLowerCase())).slice(0, 200);
}

// =====================================================================================================================
// graph-mail (its mapping: src/connectors/graph-mail/index.ts)

const GRAPH_ROLE_FOLDERS = { inbox: 'inbox', sent: 'sentitems', drafts: 'drafts', trash: 'deleteditems', junk: 'junkemail', archive: 'archive' } as const;
type Role = keyof typeof GRAPH_ROLE_FOLDERS;
const ROLES = Object.keys(GRAPH_ROLE_FOLDERS) as Role[];
const SIZE_EXPAND = `$expand=singleValueExtendedProperties(${enc("$filter=id eq 'Integer 0x0E08'")})`;
const LIST_SELECT = '$select=id,receivedDateTime,from,toRecipients,ccRecipients,subject,bodyPreview,isRead,isDraft,flag,hasAttachments';
const FOLDER_SELECT = '$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount';
const SKIPTOKEN_RE = /^st:[A-Za-z0-9._~%+/=!*'(),-]{1,4000}$/;
const SKIP_RE = /^sk:[1-9]\d{0,5}$/;
const GRAPH_ID_RE = /^[!-~]{1,512}$/;

interface GraphFolder { id: string; displayName: string; total: number | null; unread: number | null; children: number }
function folderOf(v: unknown): GraphFolder | null {
  if (!isObj(v) || typeof v.id !== 'string' || typeof v.displayName !== 'string') return null;
  const n = (x: unknown): number | null => (typeof x === 'number' && Number.isInteger(x) && x >= 0 ? x : null);
  return { id: v.id, displayName: v.displayName, total: n(v.totalItemCount), unread: n(v.unreadItemCount), children: n(v.childFolderCount) ?? 0 };
}
function nextPath(link: unknown): string | null {
  if (typeof link !== 'string') return null;
  try {
    const u = new URL(link);
    return u.protocol === 'https:' && u.hostname === 'graph.microsoft.com' ? u.pathname + u.search : null;
  } catch {
    return null;
  }
}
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
    if (isObj(p) && typeof p.id === 'string' && /^integer\s+0x0*e08$/i.test(p.id.trim())) {
      const n = Number(p.value);
      return Number.isSafeInteger(n) && n >= 0 ? n : null;
    }
  }
  return null;
}
function graphFlags(m: Record<string, unknown>) {
  const flag = isObj(m.flag) ? m.flag.flagStatus : null;
  return { seen: m.isRead === true, flagged: flag === 'flagged', answered: false, draft: m.isDraft === true };
}
function isoOrNull(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}
/** Part 3.1.2: an entry when `emailAddress` is an object with a string address; a non-string name is null. */
function addressEntry(v: unknown): { name: string | null; address: string } | null {
  const e = isObj(v) && isObj(v.emailAddress) ? v.emailAddress : null;
  if (e === null || typeof e.address !== 'string') return null;
  return { name: str(e.name), address: e.address };
}
function addressEntries(v: unknown): { name: string | null; address: string }[] {
  return Array.isArray(v) ? v.map(addressEntry).filter((a): a is { name: string | null; address: string } => a !== null) : [];
}
function kqlWords(prefix: string, v: string): string[] {
  return v.replace(/[^\p{L}\p{N}@._+-]+/gu, ' ').trim().split(' ').filter((w) => w.length > 0).slice(0, 20).map((w) => `${prefix}${w}`);
}

export function fakeGraphConnector(world: World): FakeLinkedConnector {
  const calls: FakeLinkedConnector['calls'] = [];
  const requests: string[] = [];
  const api = requester('graph.microsoft.com', world, requests, 'm365');
  const memo = new Map<string, { fullName: string; urlPart: string }>();
  const remember = (c: MailContainerDto, urlPart: string): MailContainerDto => {
    memo.set(c.local, { fullName: c.fullName, urlPart });
    return c;
  };

  const allFolders = (): { folder: GraphFolder; path: string[] }[] => {
    const out: { folder: GraphFolder; path: string[] }[] = [];
    let n = 0;
    const listLevel = (base: string, prefix: string[]): { folder: GraphFolder; path: string[] }[] => {
      const level: { folder: GraphFolder; path: string[] }[] = [];
      let path: string | null = `${base}?${FOLDER_SELECT}&$top=100`;
      while (path !== null) {
        if (++n > 60) throw new BridgeError('too_large', { reason: 'too_many_folders', limit: 1000 });
        const body = api.getJson(path);
        for (const v of Array.isArray(body.value) ? body.value : []) {
          const f = folderOf(v);
          if (f !== null) level.push({ folder: f, path: [...prefix, f.displayName] });
        }
        if (out.length + level.length > 1000) throw new BridgeError('too_large', { reason: 'too_many_folders', limit: 1000 });
        // R3 (as the real connector, D4c-mail-3): the next page is rebuilt on our base from the link's $skiptoken or $skip,
        // never sent as the server spelled it. S2 made the real entry this file's reference side (the frozen copies, which
        // sent the link verbatim, are retired), so the fake follows the real request shape.
        const link = nextPath(body['@odata.nextLink']);
        if (link === null) {
          path = null;
        } else {
          const q = new URL(`https://x${link}`).searchParams;
          const st = q.get('$skiptoken');
          const sk = q.get('$skip');
          path = st !== null ? `${base}?${FOLDER_SELECT}&$top=100&$skiptoken=${enc(st)}`
            : sk !== null && /^[1-9]\d{0,5}$/.test(sk) ? `${base}?${FOLDER_SELECT}&$top=100&$skip=${sk}` : null;
        }
      }
      return level;
    };
    let frontier = listLevel('/v1.0/me/mailFolders', []);
    for (let depth = 0; frontier.length > 0 && depth < 6; depth++) {
      out.push(...frontier);
      const next: { folder: GraphFolder; path: string[] }[] = [];
      for (const f of frontier) if (f.folder.children > 0) next.push(...listLevel(`/v1.0/me/mailFolders/${enc(f.folder.id)}/childFolders`, f.path));
      frontier = next;
    }
    return out;
  };
  const wellKnown = (role: Role): { id: string; displayName: string } | null => {
    const b = api.get(`/v1.0/me/mailFolders/${GRAPH_ROLE_FOLDERS[role]}?$select=id,displayName`, { absent: true });
    if (b === null) return null;
    const f = folderOf(parseJsonObject(b));
    return f === null ? null : { id: f.id, displayName: f.displayName };
  };
  const listed = (f: { folder: GraphFolder; path: string[] }, role: Role | null): MailContainerDto => remember({
    local: `id:${f.folder.id}`, name: f.folder.displayName, fullName: f.path.join('/'), path: f.path, kind: 'folder', role, roleHints: [],
    selectable: true, messages: f.folder.total, unseen: f.folder.unread,
  } as unknown as MailContainerDto, enc(f.folder.id));

  const metaOf = (gid: string): { m: Record<string, unknown>; containerName: string | null } => {
    const m = api.getJson(`/v1.0/me/messages/${enc(gid)}?$select=id,parentFolderId,receivedDateTime,isRead,isDraft,flag&${SIZE_EXPAND}`);
    let containerName: string | null = null;
    const parent = str(m.parentFolderId);
    if (parent !== null && GRAPH_ID_RE.test(parent)) {
      try {
        const f = api.getJson(`/v1.0/me/mailFolders/${enc(parent)}?$select=displayName`);
        containerName = str(f.displayName);
      } catch (e) {
        if (!(e instanceof BridgeError) || e.code !== 'not_found') throw e;
      }
    }
    return { m, containerName };
  };
  const rawOf = (gid: string): Uint8Array | null => {
    try {
      return api.get(`/v1.0/me/messages/${enc(gid)}/$value`, { maxBytes: LIMITS.fullParseMaxBytes });
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'too_large') return null;
      throw e;
    }
  };

  const impl: Impl = {
    async listContainers() {
      const all = allFolders();
      const roleOf = new Map<string, Role>();
      for (const r of ROLES) {
        const wk = wellKnown(r);
        if (wk !== null) roleOf.set(wk.id, r);
      }
      return all.map((f) => listed(f, roleOf.get(f.folder.id) ?? null));
    },
    async resolveContainer(ref) {
      if (!('ref' in ref)) throw new Error('fake: only {ref}');
      const role = ref.ref.trim().toLowerCase();
      if ((ROLES as string[]).includes(role)) {
        const wk = wellKnown(role as Role);
        if (wk === null) throw new BridgeError('not_found', { field: 'folder' });
        const name = GRAPH_ROLE_FOLDERS[role as Role];
        return remember({
          local: `wk:${name}`, name: wk.displayName, fullName: wk.displayName, path: [wk.displayName], kind: 'folder', role, roleHints: [],
          selectable: true, messages: null, unseen: null,
        } as unknown as MailContainerDto, name);
      }
      const all = allFolders();
      const hit = all.find((f) => f.path.join('/') === ref.ref) ?? all.find((f) => f.path.join('/').toLowerCase() === ref.ref.toLowerCase());
      if (hit === undefined) throw new BridgeError('not_found', { field: 'folder' });
      return listed(hit, null);
    },
    async search(q, page) {
      const c = memo.get(q.container);
      if (c === undefined) throw new BridgeError('internal');
      const pos = page.position;
      const token = pos === null ? null : (pos as { t: string }).t;
      const base = `/v1.0/me/mailFolders/${c.urlPart}/messages?${LIST_SELECT}&${SIZE_EXPAND}&$top=${page.limit}`;
      const pagePart = token === null ? '' : token.startsWith('st:') ? `&$skiptoken=${token.slice(3)}` : `&$skip=${token.slice(3)}`;
      const words = [...kqlWords('from:', q.from ?? ''), ...kqlWords('to:', q.to ?? ''), ...kqlWords('subject:', q.subject ?? ''), ...kqlWords('', q.text ?? '')];
      const unread = q.unreadOnly === true;
      const flagged = q.flaggedOnly === true;
      let path: string;
      let clientFilter = false;
      if (words.length > 0) {
        if (q.since !== undefined) words.push(`received>=${q.since}`);
        if (q.before !== undefined) words.push(`received<${q.before}`);
        path = `${base}&$search=${enc(`"${words.join(' ')}"`)}${pagePart}`;
        clientFilter = unread || flagged;
      } else {
        const f = [`receivedDateTime ge ${q.since !== undefined ? `${q.since}T00:00:00Z` : '1900-01-01T00:00:00Z'}`];
        if (q.before !== undefined) f.push(`receivedDateTime lt ${q.before}T00:00:00Z`);
        if (unread) f.push('isRead eq false');
        if (flagged) f.push("flag/flagStatus eq 'flagged'");
        path = `${base}&$filter=${enc(f.join(' and '))}&$orderby=${enc('receivedDateTime desc')}${pagePart}`;
      }
      const body = api.getJson(path);
      const items: unknown[] = [];
      for (const v of Array.isArray(body.value) ? body.value : []) {
        if (!isObj(v)) continue;
        const gid = str(v.id);
        if (gid === null || !GRAPH_ID_RE.test(gid)) continue;
        // An id too short for a legacy id (under 6 characters) fails the search where today's envelopeOf did (before the filter).
        if (gid.length < 6) throw new BridgeError('internal');
        const flags = graphFlags(v);
        if (clientFilter && ((unread && flags.seen) || (flagged && !flags.flagged))) continue;
        const from = addressEntry(v.from);
        items.push({
          local: gid, containers: [q.container], containerName: c.fullName, receivedAt: isoOrNull(v.receivedDateTime), flags,
          sizeBytes: sizeOf(v), hasAttachments: typeof v.hasAttachments === 'boolean' ? v.hasAttachments : null,
          snippet: q.includeSnippets && typeof v.bodyPreview === 'string' ? { kind: 'text', text: v.bodyPreview } : null,
          addresses: { from: from === null ? [] : [from], to: addressEntries(v.toRecipients), cc: addressEntries(v.ccRecipients) },
          subject: str(v.subject), headersDecoded: true,
        });
        if (items.length >= page.limit) break;
      }
      const t = pageTokenOf(body['@odata.nextLink']);
      return { items, next: t === null ? null : { f: q.container, t } };
    },
    async fetchMessage(gid, o) {
      const { m, containerName } = metaOf(gid);
      const size = sizeOf(m);
      const summary = { containerName, receivedAt: isoOrNull(m.receivedDateTime), flags: graphFlags(m) };
      if (o.mode === 'attachment') {
        if (size !== null && !isFullParse(size)) throw new BridgeError('too_large', { limit: LIMITS.fullParseMaxBytes });
        const raw = rawOf(gid);
        if (raw === null) throw new BridgeError('too_large', { limit: LIMITS.fullParseMaxBytes });
        return { mode: 'attachment', bytes: raw, sizeBytes: size ?? raw.byteLength };
      }
      if (o.mode !== 'get') throw new BridgeError('internal');
      const raw = size === null || isFullParse(size) ? rawOf(gid) : null;
      if (raw !== null) return { mode: 'linked', form: 'raw', bytes: raw, providerSize: size, summary };
      const full = api.getJson(`/v1.0/me/messages/${enc(gid)}?$select=internetMessageHeaders,subject,from,toRecipients,ccRecipients,bccRecipients,replyTo,internetMessageId,receivedDateTime,body`);
      const atts = api.getJson(`/v1.0/me/messages/${enc(gid)}/attachments?$select=name,contentType,size,isInline&$top=100`);
      const all = Array.isArray(full.internetMessageHeaders)
        ? full.internetMessageHeaders.filter(isObj).map((h) => ({ name: str(h.name) ?? '', value: str(h.value) ?? '' }))
        : [];
      const transportHeaders = all.length > 0;
      const from = addressEntry(full.from);
      const b = isObj(full.body) ? full.body : null;
      return {
        mode: 'linked', form: 'rebuilt', providerSize: size, summary,
        rebuilt: {
          headers: keepSet(all),
          transportHeaders,
          structured: transportHeaders ? null : {
            from: from === null ? [] : [from], to: addressEntries(full.toRecipients), cc: addressEntries(full.ccRecipients),
            bcc: addressEntries(full.bccRecipients), replyTo: addressEntries(full.replyTo), subject: str(full.subject),
            messageId: str(full.internetMessageId), receivedAt: isoOrNull(full.receivedDateTime),
          },
          body: b !== null && typeof b.content === 'string' ? { kind: b.contentType === 'html' ? 'html' : 'text', content: b.content } : null,
          attachments: (Array.isArray(atts.value) ? atts.value : []).filter(isObj).slice(0, 500).map((x) => ({
            filename: str(x.name), mimeType: str(x.contentType) ?? 'application/octet-stream', sizeBytes: typeof x.size === 'number' ? x.size : 0, inline: x.isInline === true,
          })),
        },
      };
    },
  };
  return { conn: checkedOf(impl, calls), calls, requests };
}

// =====================================================================================================================
// gmail-mail (its mapping: src/connectors/gmail-mail/index.ts)

const GMAIL_ROLE_LABELS: Readonly<Record<string, string>> = { inbox: 'INBOX', sent: 'SENT', drafts: 'DRAFT', trash: 'TRASH', junk: 'SPAM' };
const ROLE_OF_LABEL: Readonly<Record<string, string>> = { INBOX: 'inbox', SENT: 'sent', DRAFT: 'drafts', TRASH: 'trash', SPAM: 'junk' };
const LISTED_SYSTEM = new Set(['INBOX', 'SENT', 'DRAFT', 'SPAM', 'TRASH', 'STARRED', 'IMPORTANT']);
const LABEL_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const PAGE_TOKEN_RE = /^[A-Za-z0-9_-]{1,512}$/;
const GMAIL_ID_RE = /^[0-9a-f]{6,32}$/;
const META_HEADERS = ['From', 'To', 'Cc', 'Subject', 'Date', 'Message-ID', 'Content-Type'];
const LOCATION_ORDER = ['INBOX', 'SENT', 'DRAFT', 'SPAM', 'TRASH'];

function gmailFlags(ids: readonly string[]) {
  return { seen: !ids.includes('UNREAD'), flagged: ids.includes('STARRED'), answered: false, draft: ids.includes('DRAFT') };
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
function headerBlock(headers: readonly { name: string; value: string }[]): Uint8Array {
  const lines = headers.filter((h) => /^[A-Za-z][A-Za-z0-9-]{0,40}$/.test(h.name)).map((h) => `${h.name}: ${h.value.replace(/[\r\n\u0000]+/g, ' ').slice(0, 8000)}`);
  return new TextEncoder().encode(lines.join('\r\n'));
}
interface Walk {
  html: { data: Uint8Array; charset: string | undefined } | null;
  text: { data: Uint8Array; charset: string | undefined } | null;
  attachments: { filename: string | null; mimeType: string; sizeBytes: number; inline: boolean }[];
}
function walkParts(payload: unknown): Walk {
  const out: Walk = { html: null, text: null, attachments: [] };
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

const labelContainer = (id: string, name: string, counts: { messages: number | null; unseen: number | null } = { messages: null, unseen: null }) => ({
  local: id, name, fullName: name, path: [name], kind: 'label', role: ROLE_OF_LABEL[id] ?? null, roleHints: [], selectable: true, ...counts,
});
const ALL_MAIL_CONTAINER = Object.freeze({
  local: '*', name: 'All Mail', fullName: 'All Mail', path: ['All Mail'], kind: 'virtual', role: null, roleHints: [], selectable: true, messages: null, unseen: null,
});

export function fakeGmailConnector(world: World): FakeLinkedConnector {
  const calls: FakeLinkedConnector['calls'] = [];
  const requests: string[] = [];
  const api = requester('gmail.googleapis.com', world, requests, 'gmail');
  const labels = (): { id: string; name: string; type: string }[] => {
    const body = api.getJson('/gmail/v1/users/me/labels');
    const out: { id: string; name: string; type: string }[] = [];
    for (const l of Array.isArray(body.labels) ? body.labels : []) {
      if (!isObj(l) || typeof l.id !== 'string' || !LABEL_ID_RE.test(l.id) || typeof l.name !== 'string') continue;
      out.push({ id: l.id, name: l.name, type: str(l.type) ?? 'user' });
    }
    return out;
  };
  // Every container returned, by local, with its full name (the search page's container name), as the connector's memo.
  const names = new Map<string, string>();
  const named = <C extends { local: string; fullName: string }>(c: C): C => { names.set(c.local, c.fullName); return c; };
  const rawOf = (gid: string): Uint8Array | null => {
    let body: Record<string, unknown>;
    try {
      body = api.getJson(`/gmail/v1/users/me/messages/${gid}?format=raw`, LIMITS.linkedRawMaxBytes);
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'too_large') return null;
      throw e;
    }
    const raw = decodeGmailB64(body.raw);
    if (raw === null) throw new BridgeError('upstream_unavailable', { reason: 'gmail_malformed' });
    return raw.byteLength > LIMITS.fullParseMaxBytes ? null : raw;
  };

  const impl: Impl = {
    async listContainers() {
      const all = labels().filter((l) => (l.type === 'system' ? LISTED_SYSTEM.has(l.id) : true));
      if (all.length > 1000) throw new BridgeError('too_large', { reason: 'too_many_folders', limit: 1000 });
      const counts = await mapLimit(all.slice(0, LIMITS.linkedFolderCountsMax), LIMITS.linkedConcurrency, async (l) => {
        const b = api.get(`/gmail/v1/users/me/labels/${enc(l.id)}`, { absent: true });
        if (b === null) return null;
        const o = parseJsonObject(b);
        if (o === null) return null;
        const n = (x: unknown): number | null => (typeof x === 'number' && Number.isInteger(x) && x >= 0 ? x : null);
        return { messages: n(o.messagesTotal), unseen: n(o.messagesUnread) };
      });
      return [...all.map((l, i) => named(labelContainer(l.id, l.name, counts[i] ?? undefined))), named(ALL_MAIL_CONTAINER)];
    },
    async resolveContainer(ref) {
      if (!('ref' in ref)) throw new Error('fake: only {ref}');
      const f = ref.ref.trim();
      const role = f.toLowerCase();
      if (role === 'all mail' || role === 'all') return named(ALL_MAIL_CONTAINER);
      if (role === 'archive') throw new BridgeError('not_found', { field: 'folder' });
      const roleLabel = GMAIL_ROLE_LABELS[role];
      if (roleLabel !== undefined) return named(labelContainer(roleLabel, roleLabel));
      const all = labels();
      const hit = all.find((l) => l.name === f) ?? all.find((l) => l.id === f) ?? all.find((l) => l.name.toLowerCase() === role);
      if (hit === undefined) throw new BridgeError('not_found', { field: 'folder' });
      return named(labelContainer(hit.id, hit.name));
    },
    async search(q, page) {
      const containerName = names.get(q.container);
      if (containerName === undefined) throw new BridgeError('internal');
      const labelId = q.container === '*' ? null : q.container;
      const terms: string[] = [];
      if (q.from !== undefined) terms.push(`from:${quoteTerm(q.from)}`);
      if (q.to !== undefined) terms.push(`to:${quoteTerm(q.to)}`);
      if (q.subject !== undefined) terms.push(`subject:${quoteTerm(q.subject)}`);
      if (q.text !== undefined) terms.push(quoteTerm(q.text));
      if (q.since !== undefined) terms.push(`after:${dateToEpochSec(q.since) - 1}`);
      if (q.before !== undefined) terms.push(`before:${dateToEpochSec(q.before)}`);
      if (q.unreadOnly === true) terms.push('is:unread');
      if (q.flaggedOnly === true) terms.push('is:starred');
      let path = `/gmail/v1/users/me/messages?maxResults=${page.limit}`;
      if (labelId !== null) path += `&labelIds=${enc(labelId)}`;
      if (terms.length > 0) path += `&q=${enc(terms.join(' '))}`;
      if (page.position !== null) path += `&pageToken=${enc((page.position as { t: string }).t)}`;
      const body = api.getJson(path);
      const ids = (Array.isArray(body.messages) ? body.messages : [])
        .map((m) => (isObj(m) ? str(m.id) : null))
        .filter((id): id is string => id !== null && GMAIL_ID_RE.test(id))
        .slice(0, page.limit);
      const container = q.container;
      const hits = await mapLimit(ids, LIMITS.linkedConcurrency, async (gid) => {
        const qs = META_HEADERS.map((h) => `metadataHeaders=${enc(h)}`).join('&');
        const b = api.get(`/gmail/v1/users/me/messages/${gid}?format=metadata&${qs}`, { absent: true });
        if (b === null) return null;
        const m = parseJsonObject(b);
        if (m === null) return null;
        const payloadType = isObj(m.payload) ? (str(m.payload.mimeType) ?? '').toLowerCase() : '';
        return {
          local: gid, containers: [container], containerName,
          receivedAt: internalIso(m.internalDate), flags: gmailFlags(labelIdsOf(m)), sizeBytes: sizeEstimate(m.sizeEstimate),
          hasAttachments: payloadType === 'multipart/mixed' ? true : null,
          snippet: q.includeSnippets && typeof m.snippet === 'string' ? { kind: 'text', text: m.snippet } : null,
          headerBlock: headerBlock(headerList(m.payload)),
        };
      });
      const next = str(body.nextPageToken);
      return {
        items: hits.filter((h) => h !== null),
        next: next !== null && PAGE_TOKEN_RE.test(next) ? { f: container, t: next } : null,
      };
    },
    async fetchMessage(gid, o) {
      const m = api.getJson(`/gmail/v1/users/me/messages/${gid}?format=minimal`);
      const ids = labelIdsOf(m);
      const size = sizeEstimate(m.sizeEstimate);
      const summary = { containerName: LOCATION_ORDER.find((l) => ids.includes(l)) ?? 'All Mail', receivedAt: internalIso(m.internalDate), flags: gmailFlags(ids) };
      if (o.mode === 'attachment') {
        if (size !== null && !isFullParse(size)) throw new BridgeError('too_large', { limit: LIMITS.fullParseMaxBytes });
        const raw = rawOf(gid);
        if (raw === null) throw new BridgeError('too_large', { limit: LIMITS.fullParseMaxBytes });
        return { mode: 'attachment', bytes: raw, sizeBytes: raw.byteLength };
      }
      if (o.mode !== 'get') throw new BridgeError('internal');
      const raw = size === null || isFullParse(size) ? rawOf(gid) : null;
      if (raw !== null) return { mode: 'linked', form: 'raw', bytes: raw, providerSize: size, summary };
      const full = api.getJson(`/gmail/v1/users/me/messages/${gid}?format=full`, LIMITS.linkedRawMaxBytes);
      const parts = walkParts(full.payload);
      const pick = parts.html !== null ? { kind: 'html' as const, p: parts.html } : parts.text !== null ? { kind: 'text' as const, p: parts.text } : null;
      return {
        mode: 'linked', form: 'rebuilt', providerSize: size, summary,
        rebuilt: {
          headers: keepSet(headerList(full.payload)), transportHeaders: true, structured: null,
          body: pick === null ? null : { kind: pick.kind, content: decodeCharset(pick.p.data, pick.p.charset) },
          attachments: parts.attachments,
        },
      };
    },
  };
  return { conn: checkedOf(impl, calls), calls, requests };
}

// =====================================================================================================================
// Run 2 S2: Google and Microsoft accounts declared through STORED SETTINGS (the M365_* / GMAIL_* variables configure
// nothing), for the tests of the REST mail entry (test/unit/linked/*.test.ts, linked-ops, linked-entitlement):
//  - restDeps: createTestDeps with a strong LINKED_TOKEN_KEY, env.STATE reaching the FakeState (the secrets broker), the
//    apps `ms` (the fake's Microsoft client, authority = the fake's tenant, so the token URL is the one FakeLinked answers)
//    and `google`, their client secrets sealed under their refs, the accounts stored as a settings document AND the
//    request Config overlaid with it (what src/mcp/handler.ts does per request);
//  - linkRest: a link3 sign-in of an account with the fake's current refresh token, its granted scopes and the address;
//  - restEntry: the entry of an account (createRestMailEntry over its visible binding).
// Default accounts: `m365` (app `ms`) and `gmail` (app `google`), read-only switches, as the pre-S2 linked accounts were.

import type { MailService } from '../../../../src/core/services';
import { withSettings } from '../../../../src/core/config';
import type { Env } from '../../../../src/core/env';
import { createRestMailEntry } from '../../../../src/categories/mail/entry';
import { visibleBindings } from '../../../../src/gateway/accounts';
import type { OAuthApp } from '../../../../src/gateway/oauth/providers';
import { secretRefOf, type PanelAccount } from '../../../../src/settings/doc';
import { resetSettingsCache } from '../../../../src/settings/store';
import {
  GMAIL_ADDRESS, GMAIL_CLIENT, GMAIL_SECRET, LINK_KEY, M365_ADDRESS, M365_CLIENT, M365_SECRET, M365_TENANT,
} from '../../../fakes/fake-linked';
import { FakeState } from '../../../fakes/fake-state';
import { createTestDeps, type TestDeps } from '../../../fakes/test-deps';
import { panelDoc, panelSnapshot } from '../../config/helpers';
import { seedAppSecret, seedLink, stateNamespace } from '../../gateway/oauth/helpers';

/** The two panel apps of the REST tests (the fake providers' clients). */
export const REST_APPS: { readonly ms: OAuthApp; readonly google: OAuthApp } = Object.freeze({
  ms: Object.freeze({ id: 'ms', provider: 'microsoft', clientId: M365_CLIENT, authority: M365_TENANT }),
  google: Object.freeze({ id: 'google', provider: 'google', clientId: GMAIL_CLIENT, authority: 'google' }),
});

/** Read-only switches (the pre-S2 linked accounts were read-only). */
export const READ_ONLY_SWITCHES = Object.freeze({ ops: Object.freeze({ read: true, write: false, send: false }) });

/** A panel account of the REST tests (label = id; switches on unless `over` says otherwise). */
export function restAccount(id: string, app: 'ms' | 'google', over: Partial<PanelAccount> = {}): PanelAccount {
  return { id, label: id, app, enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false, ...over };
}

/** The default accounts: `m365` on `ms` and `gmail` on `google`, read-only switches. */
export function defaultRestAccounts(): PanelAccount[] {
  return [
    restAccount('m365', 'ms', { ops: { ...READ_ONLY_SWITCHES.ops } }),
    restAccount('gmail', 'google', { ops: { ...READ_ONLY_SWITCHES.ops } }),
  ];
}

export interface RestDepsOptions {
  readonly fetch?: typeof fetch;
  readonly env?: Partial<Env>;
  readonly accounts?: readonly PanelAccount[];
  readonly budgetMs?: number;
  readonly now?: () => number;
}

/** createTestDeps with the panel accounts declared through stored settings (see the section header). */
export async function restDeps(o: RestDepsOptions = {}): Promise<TestDeps> {
  const now = o.now ?? (() => Date.now());
  const state = new FakeState({ now });
  const t = createTestDeps({
    env: { LINKED_TOKEN_KEY: LINK_KEY, STATE: stateNamespace(state), ...o.env } as Partial<Env>,
    state, now, ...(o.fetch !== undefined ? { fetch: o.fetch } : {}), ...(o.budgetMs !== undefined ? { budgetMs: o.budgetMs } : {}),
  });
  const apps = {
    ms: { provider: 'microsoft' as const, label: 'Microsoft', clientId: M365_CLIENT, authority: M365_TENANT, secretRef: await secretRefOf(REST_APPS.ms) },
    google: { provider: 'google' as const, label: 'Google', clientId: GMAIL_CLIENT, authority: 'google', secretRef: await secretRefOf(REST_APPS.google) },
  };
  const doc = panelDoc({ apps, accounts: [...(o.accounts ?? defaultRestAccounts())] });
  const head = await state.settingsGet(-1);
  await state.settingsApply(head.rev, JSON.stringify(doc), 'seed', null);
  // The store's per-isolate head cache is keyed by revision only (a fresh FakeState starts at revision 1 again).
  resetSettingsCache();
  if (t.env.LINKED_TOKEN_KEY !== undefined) {
    await seedAppSecret(t.env, state, REST_APPS.ms, M365_SECRET);
    await seedAppSecret(t.env, state, REST_APPS.google, GMAIL_SECRET);
  }
  const cfg = withSettings(t.cfg, panelSnapshot(doc));
  t.deps.cfg = cfg;
  return { ...t, cfg };
}

/**
 * Signs `account` in (default: the account named after `p`) with the fake's current refresh token of `p`, its scopes and
 * the fake identity's address, sealed in the link3 form for the account's app. `env` seals it (another key: a link the
 * deployment cannot open); `app` the app it is sealed for (another client id: a link that no longer opens).
 */
export async function linkRest(t: TestDeps, fake: FakeLinked, p: 'm365' | 'gmail', o: { account?: string; env?: Env; app?: OAuthApp } = {}): Promise<void> {
  const tok = fake.tokens[p];
  const app = o.app ?? (p === 'm365' ? REST_APPS.ms : REST_APPS.google);
  await seedLink(o.env ?? t.env, t.state, o.account ?? p, app, {
    refreshToken: tok.refresh, scopes: tok.scope.trim().split(/\s+/), address: p === 'm365' ? M365_ADDRESS : GMAIL_ADDRESS,
  });
}

/** The REST mail entry of `account` (its visible mail binding in `t.deps`); throws when the account has no binding. */
export function restEntry(t: TestDeps, account: string): MailService {
  const vb = visibleBindings(t.deps, { tags: '*' }, 'mail').find((b) => b.account === account);
  if (vb === undefined) throw new Error(`linked-fakes: no visible mail binding for ${account}`);
  return createRestMailEntry(t.deps, t.sctx, vb);
}
