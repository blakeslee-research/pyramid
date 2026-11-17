// The toy connector's code (P5a doc test): the Quillpost API of ./manifest mapped to the mail category's DTOs, written
// from docs/CONNECTORS.md and the template alone. Read-only: no update, saveDraft, saveSentCopy or threadRef. Not
// registered; its kit run and rule scan are test/unit/connectors/toy-connector.test.ts.
import { asLocal, BridgeError, defineConnector, isLocalId, json, KIT_LIMITS, statusToError } from '../../../src/gateway/kit';
import type { ConnectorHandles, HttpResponse, Json, LocalId } from '../../../src/gateway/contract';
import type {
  MailConnector, MailContainerDto, MailContainerListDto, MailContainerRef, MailEnvelopeDto, MailFetchedDto, MailFetchOptions,
  MailFolderRole, MailListOptions, MailPageRequest, MailQuery, MailSearchPageDto,
} from '../../../src/categories/mail/dto';
import { toyMailManifest } from './manifest';

/** The most folder pages one listing reads (the declaration's requestsPerCall counts them). */
const FOLDER_PAGES_MAX = 10;
/** Time a further folder page needs before the deadline. */
const PAGE_MARGIN_MS = 2_000;

type Obj = { readonly [k: string]: Json };
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);
const bool = (v: unknown): boolean | null => (typeof v === 'boolean' ? v : null);
const count = (v: unknown): number | null => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null);
/** A provider time as Date.prototype.toISOString, or null. */
function iso(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const ms = Date.parse(v);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}
/** The folder roles, as the API spells them. */
function roleOf(v: unknown): MailFolderRole | null {
  return v === 'inbox' || v === 'sent' || v === 'drafts' || v === 'trash' || v === 'junk' || v === 'archive' ? v : null;
}
/** The route captures' classes: an id that fits none is never sent. */
const isFolderId = (s: string): boolean => /^[A-Za-z0-9_-]{1,128}$/.test(s);
const isMessageId = (s: string): boolean => /^[A-Za-z0-9]{6,32}$/.test(s);
/** A page token the API handed out that a position may carry (MailPositionDto's `t`). */
const isPageToken = (s: string): boolean => /^[A-Za-z0-9._~%+/=:!*'(),-]{1,4096}$/.test(s);

/** One folder of the listing, before its path is known. */
interface RawFolder { readonly id: string; readonly name: string; readonly parentId: string | null; readonly role: MailFolderRole | null; readonly total: number | null; readonly unread: number | null }

function createToyMail(h: ConnectorHandles<unknown>): MailConnector {
  /** One GET on a declared route, status mapped (never with the body's text). */
  async function get(route: string, path: string): Promise<HttpResponse> {
    const res = await h.http({ route, method: 'GET', path });
    const failure = statusToError(res, { nowMs: h.now() });
    if (failure !== null) throw failure;
    return res;
  }

  /** Every folder, page by page (at most FOLDER_PAGES_MAX pages; a token that is not one the API spells ends the walk). */
  async function folders(): Promise<RawFolder[]> {
    const out: RawFolder[] = [];
    let token: string | null = null;
    for (let page = 0; page < FOLDER_PAGES_MAX; page++) {
      if (page > 0 && h.deadlineAt - h.now() < PAGE_MARGIN_MS) {
        h.log.event('page', { route: 'folders', reason: 'timeout' });
        break;
      }
      const res = await get('folders', token === null ? '/v2/folders' : `/v2/folders?pageToken=${encodeURIComponent(token)}`);
      const body = json(res);
      const list = body.folders;
      for (const f of Array.isArray(list) ? list : []) {
        const id = isObj(f) ? str(f.id) : null;
        const name = isObj(f) ? str(f.name) : null;
        if (!isObj(f) || id === null || name === null || !isFolderId(id) || name.length === 0) {
          h.log.event('skip_malformed', { route: 'folders', reason: 'malformed' });
          continue;
        }
        out.push({ id, name, parentId: str(f.parentId), role: roleOf(f.role), total: count(f.total), unread: count(f.unread) });
      }
      const next = str(body.nextPageToken);
      if (next === null) return out;
      if (!/^f[0-9]{1,6}$/.test(next)) {
        h.log.event('page', { route: 'folders', reason: 'truncated' });
        return out;
      }
      token = next;
    }
    h.log.event('page', { route: 'folders', reason: 'limit' });
    return out;
  }

  /** The DTO of each folder, in listing order; a folder's path is its parents' names, then its own. */
  function containers(raw: readonly RawFolder[], counts: boolean): MailContainerDto[] {
    const byId = new Map<string, RawFolder>();
    for (const f of raw) byId.set(f.id, f);
    const out: MailContainerDto[] = [];
    for (const f of raw) {
      const path: string[] = [f.name];
      let at = f.parentId === null ? undefined : byId.get(f.parentId);
      for (let depth = 0; at !== undefined && depth < 16; depth++) {
        path.unshift(at.name);
        at = at.parentId === null ? undefined : byId.get(at.parentId);
      }
      out.push({
        local: asLocal(f.id), name: f.name, fullName: path.join('/'), path, kind: 'folder', role: f.role, roleHints: [],
        selectable: true, messages: counts ? f.total : null, unseen: counts ? f.unread : null,
      });
    }
    return out;
  }

  async function listContainers(o?: MailListOptions): Promise<MailContainerListDto> {
    return containers(await folders(), o?.counts === true);
  }

  async function resolveContainer(ref: MailContainerRef): Promise<MailContainerDto> {
    const r = ref as { readonly role?: unknown; readonly ref?: unknown; readonly field?: unknown; readonly local?: unknown };
    if (typeof r.local === 'string') {
      if (!isLocalId(r.local) || !isFolderId(r.local)) throw new BridgeError('internal');
    } else if (typeof r.ref === 'string') {
      if (r.field !== 'folder' && r.field !== 'moveTo') throw new BridgeError('internal');
    } else if (roleOf(r.role) === null) {
      throw new BridgeError('internal');
    }
    const all = containers(await folders(), false);
    if (typeof r.local === 'string') {
      const local = r.local;
      return all.find((c) => c.local === local) ?? fail(new BridgeError('not_found'));
    }
    if (typeof r.ref === 'string') {
      const field = r.field === 'moveTo' ? 'moveTo' : 'folder';
      const role = roleOf(r.ref.toLowerCase());
      if (role !== null) return all.find((c) => c.role === role) ?? fail(new BridgeError('unsupported', { reason: 'folder_role_missing' }));
      const name = r.ref;
      return all.find((c) => c.fullName === name) ?? fail(new BridgeError('not_found', { field }));
    }
    const role = roleOf(r.role);
    return all.find((c) => c.role === role) ?? fail(new BridgeError('unsupported', { reason: 'folder_role_missing' }));
  }

  async function search(q: MailQuery, page: MailPageRequest): Promise<MailSearchPageDto> {
    const limit = page.limit;
    if (!Number.isInteger(limit) || limit < 1 || limit > KIT_LIMITS.mailSearchMax) throw new BridgeError('internal');
    const folder = q.container;
    if (!isLocalId(folder) || !isFolderId(folder)) throw new BridgeError('internal');
    // Dates are not a criterion the API has: a deliberate answer, not a failure.
    if (q.since !== undefined || q.before !== undefined) throw new BridgeError('unsupported', { reason: 'search_criteria' });
    let token: string | null = null;
    if (page.position !== null) {
      const p = page.position as { readonly f?: unknown; readonly t?: unknown };
      if (p.f !== folder || typeof p.t !== 'string' || !isPageToken(p.t)) throw new BridgeError('internal');
      token = p.t;
    }
    const words = [q.from, q.to, q.subject, q.text].filter((w): w is string => typeof w === 'string' && w.trim().length > 0);
    const query = [
      `limit=${limit}`,
      ...(token !== null ? [`pageToken=${encodeURIComponent(token)}`] : []),
      ...(words.length > 0 ? [`q=${encodeURIComponent(words.join(' '))}`] : []),
      ...(q.unreadOnly === true ? ['unread=true'] : []),
      ...(q.flaggedOnly === true ? ['flagged=true'] : []),
    ].join('&');
    const body = json(await get('messages', `/v2/folders/${folder}/messages?${query}`));
    const folderPath = Array.isArray(body.folderPath) ? body.folderPath.filter((s): s is string => typeof s === 'string') : [];
    if (folderPath.length === 0) throw new BridgeError('upstream_unavailable', { reason: 'malformed' });
    const items: MailEnvelopeDto[] = [];
    for (const m of Array.isArray(body.messages) ? body.messages : []) {
      if (items.length >= limit) break;
      const id = isObj(m) ? str(m.id) : null;
      const headers = isObj(m) ? str(m.headers) : null;
      if (!isObj(m) || id === null || !isMessageId(id) || headers === null) {
        h.log.event('skip_malformed', { route: 'messages', reason: 'malformed' });
        continue;
      }
      const snippet = q.includeSnippets ? str(m.snippet) : null;
      items.push({
        local: asLocal(id), containers: [folder], containerName: folderPath.join('/'), receivedAt: iso(m.receivedAt),
        flags: { seen: bool(m.seen), flagged: bool(m.flagged), answered: null, draft: bool(m.draft) },
        sizeBytes: count(m.size), hasAttachments: null, snippet: snippet === null ? null : { kind: 'text', text: snippet },
        headerBlock: new TextEncoder().encode(headers),
      });
    }
    const next = str(body.nextPageToken);
    if (next !== null && !isPageToken(next)) h.log.event('page', { route: 'messages', reason: 'truncated' });
    return { items, next: next !== null && isPageToken(next) ? { f: folder, t: next } : null };
  }

  async function fetchMessage(id: LocalId, o: MailFetchOptions): Promise<MailFetchedDto> {
    const mode = (o as { readonly mode?: unknown }).mode;
    if (mode !== 'get' && mode !== 'attachment') throw new BridgeError('internal');   // 'original': a read-only connector never composes
    if (!isLocalId(id) || !isMessageId(id)) throw new BridgeError('internal');
    const meta = json(await get('message', `/v2/messages/${id}`));
    const size = count(meta.size);
    if (size === null) throw new BridgeError('upstream_unavailable', { reason: 'malformed' });
    if (size > KIT_LIMITS.fullParseMaxBytes) {
      throw mode === 'attachment'
        ? new BridgeError('too_large', { limit: KIT_LIMITS.fullParseMaxBytes })
        : new BridgeError('too_large', { reason: 'message_too_large' });
    }
    const raw = await get('message-raw', `/v2/messages/${id}/raw`);
    const bytes = raw.body.slice();
    if (mode === 'attachment') return { mode: 'attachment', bytes, sizeBytes: size };
    const path = Array.isArray(meta.folderPath) ? meta.folderPath.filter((s): s is string => typeof s === 'string') : [];
    return {
      mode: 'linked', form: 'raw', bytes, providerSize: size,
      summary: {
        containerName: path.length > 0 ? path.join('/') : null, receivedAt: iso(meta.receivedAt),
        flags: { seen: bool(meta.seen), flagged: bool(meta.flagged), answered: null, draft: bool(meta.draft) },
      },
    };
  }

  return Object.freeze({ listContainers, resolveContainer, search, fetchMessage });
}

/** Throws `e` (an expression form for `??`). */
function fail(e: BridgeError): never {
  throw e;
}

export const toyMailConnector = defineConnector(toyMailManifest, {
  capabilities: async () => toyMailManifest.baseCapabilities.slice(),
  create: (h: ConnectorHandles<unknown>): MailConnector => createToyMail(h),
});
