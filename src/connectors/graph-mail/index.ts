// The Microsoft Graph mail connector (GATEWAY-CONTRACTS C§3; D4c-mail-3 "linked mail, enforcing", recorded as built in
// C§21.1, C§21.3 A-M9 and A-M12, C§21.4 and C§21.6). Read-only: the linked Microsoft 365 account's folders, one search page, one
// message and one message's raw bytes for an attachment, over the declaration's routes (./manifest.ts) and nothing else.
//
// WHAT IT IS. The provider logic of the old Graph service (src/linked/graph.ts before it became a facade; frozen as
// test/oracle/linked-graph-head.ts), MOVED: the folder walk (allFolders, breadth first, its request and folder bounds, the
// seventh level fetched and discarded), the six well-known reads and the role map (last role wins), folder resolution by
// role keyword or by path, the message-list request (searchPath) with the client filter and the limit stop, the metadata
// read, the parent-folder read (a not_found swallowed after its status line), the raw read (a too_large of any origin →
// the large path) and the large message's structured form and attachment list. The requests, their routes (so their
// response limits), their query strings and their order are today's; the pure helpers are in
// src/protocols/mailrest/graph.ts. Every request goes through `h.http`, whose compiled checker matches it against the named
// route of the declaration.
//
// WHAT IT IS NOT. No token (the handles' bearer transport is the vault's), no policy, no cursor encoding, no legacy id
// (`mo1.`), no presentation and no untrusted text: results are raw strings and bytes the presenter
// (src/categories/mail/present/graph.ts) turns into today's tool outputs. A folder listing's next page is REBUILT on our
// base from the link's $skiptoken or $skip (rebuiltPagePath), never sent as the server spelled it. Nothing is remembered
// beyond the instance (one tool call): the containers this instance returned, so that `search` knows their name and URL
// part.
//
// STATUSES (GATEWAY-CONTRACTS C§21.6). For a non-2xx answer the connector writes the `status` log event (rendered as the vault's
// `upstream … reason:'status'` line) and throws linkedStatusError, exactly where the old service's vault wrote that line:
// at every site except the one "absent" site, the well-known read, where 404 and 410 mean "no such folder" with no line.
// Errors raised below the connector (vault, egress, handle) are rethrown as the same object. Malformed JSON →
// upstream_unavailable{graph_malformed}, with the vault's non-fatal UTF-8 decoding (parseJsonObject), never the kit's json().
import { asLocal, BridgeError, defineConnector, KIT_LIMITS, linkedStatusError } from '../../gateway/kit';
import type { ConnectorHandles, HttpResponse, LocalId } from '../../gateway/contract';
import type {
  MailConnector, MailContainerDto, MailContainerListDto, MailContainerRef, MailEnvelopeDto, MailFetchedDto, MailFetchOptions,
  MailPageRequest, MailQuery, MailRole, MailSearchPageDto,
} from '../../categories/mail/dto';
import { isFullParse } from '../../protocols/mime/parse';
import {
  attachmentsPath, childFoldersBase, flagsOf, FOLDER_DEPTH_MAX, folderGetPath, folderOf, folderPagePath, FOLDERS_BASE,
  folderUrlPart, GRAPH_FOLDER_REQUESTS_MAX, GRAPH_FOLDERS_MAX, GRAPH_ROLES, headerListOf, isGraphId, isJsonObject, isoOrNull,
  isSkip, isSkipToken, keptHeaders, listedLocal, messageFullPath, messageMetaPath, messageRawPath, pageTokenOf, parseJsonObject,
  rawAddressesOf, rawAddressOf, rebuiltPagePath, roleKeyword, searchPath, sizeOf, strOrNull, wellKnownName, wellKnownPath,
  type GraphFolder,
} from '../../protocols/mailrest/graph';
import { graphMail } from './manifest';

/** Attachments of a rebuilt message passed on (the DTO's bound; synthesizeAndParse keeps the first 100 of them). */
const REBUILT_ATTACHMENTS_MAX = 500;
/** A Graph message id shorter than this has no legacy `mo1.` id (encodeM365MessageId throws internal),
 *  so such an id fails a whole search, as in today's code. */
const LEGACY_ID_MIN = 6;

const internal = (): BridgeError => new BridgeError('internal');
const malformed = (): BridgeError => new BridgeError('upstream_unavailable', { reason: 'graph_malformed' });
const tooManyFolders = (): BridgeError => new BridgeError('too_large', { reason: 'too_many_folders', limit: GRAPH_FOLDERS_MAX });
const tooLargeToRead = (): BridgeError => new BridgeError('too_large', { limit: KIT_LIMITS.fullParseMaxBytes });
const isSuccess = (res: HttpResponse): boolean => res.status >= 200 && res.status < 300;

/** The routes this connector names (each one of the declaration's). */
type GraphRoute = 'folders' | 'folder-children' | 'well-known' | 'folder-get' | 'messages-list' | 'message-meta' | 'message-raw' | 'attachments';

/** One folder of the walk: the folder, its '/'-joined path, the display name of each level, and the route it was listed on. */
interface Listed { readonly folder: GraphFolder; readonly path: string; readonly segments: readonly string[]; readonly route: GraphRoute }

/** A container this instance returned, with the URL part of its message list. */
interface Remembered { readonly container: MailContainerDto; readonly urlPart: string }

/** What resolveContainer was asked for (exactly one variant, else internal). */
type Wanted =
  | { readonly kind: 'role'; readonly role: string }
  | { readonly kind: 'ref'; readonly text: string; readonly field: 'folder' | 'moveTo' }
  | { readonly kind: 'local'; readonly local: string };

function wantedOf(ref: MailContainerRef): Wanted {
  const { role, ref: text, field, local } = ref as { readonly role?: unknown; readonly ref?: unknown; readonly field?: unknown; readonly local?: unknown };
  if (typeof role === 'string' && text === undefined && local === undefined) return { kind: 'role', role };
  if (typeof text === 'string' && (field === 'folder' || field === 'moveTo') && role === undefined && local === undefined) return { kind: 'ref', text, field };
  if (typeof local === 'string' && role === undefined && text === undefined) return { kind: 'local', local };
  throw internal();
}

/** A listed (or path-resolved) folder as a container. */
function listedContainer(e: Listed, local: string, role: MailRole | null): MailContainerDto {
  return {
    local: asLocal(local), name: e.folder.displayName, fullName: e.path, path: [...e.segments], kind: 'folder', role, roleHints: [],
    selectable: true, messages: e.folder.total, unseen: e.folder.unread,
  };
}

/** A role-resolved folder (the well-known read) as a container: no counts. */
function roleContainer(wk: string, displayName: string, role: MailRole): MailContainerDto {
  return {
    local: asLocal(`wk:${wk}`), name: displayName, fullName: displayName, path: [displayName], kind: 'folder', role, roleHints: [],
    selectable: true, messages: null, unseen: null,
  };
}

/** A connector instance over the handles of one binding in one tool call (no I/O here). */
export function createGraphMail(h: ConnectorHandles<unknown>): MailConnector {
  /** Every container this instance returned, by local, so that `search` knows its name and URL part (one tool call only). */
  const memo = new Map<string, Remembered>();

  function remember(container: MailContainerDto, urlPart: string): MailContainerDto {
    memo.set(container.local, { container, urlPart });
    return container;
  }

  async function send(route: GraphRoute, path: string): Promise<HttpResponse> {
    return h.http({ route, method: 'GET', path });
  }

  /** The vault's status rule: the status line, then the mapped error. */
  function statusFailure(route: GraphRoute, res: HttpResponse): BridgeError {
    h.log.event('status', { route, status: res.status });
    return linkedStatusError('m365', res.status, res.headers['retry-after'] ?? null);
  }

  /** Today's getJson: a non-2xx answer → status line and error; then a JSON object, else graph_malformed. */
  async function getJson(route: GraphRoute, path: string): Promise<Record<string, unknown>> {
    const res = await send(route, path);
    if (!isSuccess(res)) throw statusFailure(route, res);
    const body = parseJsonObject(res.body);
    if (body === null) throw malformed();
    return body;
  }

  /** The id and display name of a well-known folder, or null when the mailbox has none: the ABSENT site (404/410 → null,
   *  no line; a malformed answer → null, no error). */
  async function wellKnown(wk: string): Promise<{ readonly id: string; readonly displayName: string } | null> {
    const res = await send('well-known', wellKnownPath(wk));
    if (res.status === 404 || res.status === 410) return null;
    if (!isSuccess(res)) throw statusFailure('well-known', res);
    const f = folderOf(parseJsonObject(res.body));
    return f === null ? null : { id: f.id, displayName: f.displayName };
  }

  /** Every folder (breadth first) with its path, bounded by GRAPH_FOLDERS_MAX and the request budget (today's allFolders). */
  async function allFolders(): Promise<Listed[]> {
    const out: Listed[] = [];
    let requests = 0;
    const listLevel = async (route: GraphRoute, base: string, prefix: string, above: readonly string[]): Promise<Listed[]> => {
      const level: Listed[] = [];
      let path: string | null = folderPagePath(base);
      while (path !== null) {
        requests += 1;
        if (requests > GRAPH_FOLDER_REQUESTS_MAX) throw tooManyFolders();
        const body = await getJson(route, path);
        const value = body.value;
        for (const v of Array.isArray(value) ? value : []) {
          const f = folderOf(v);
          if (f !== null) level.push({ folder: f, path: prefix === '' ? f.displayName : `${prefix}/${f.displayName}`, segments: [...above, f.displayName], route });
        }
        if (out.length + level.length > GRAPH_FOLDERS_MAX) throw tooManyFolders();
        const link = body['@odata.nextLink'];
        if (typeof link !== 'string') {
          path = null;
        } else {
          path = rebuiltPagePath(base, link);
          if (path === null) h.log.event('page', { reason: 'truncated' });
        }
      }
      return level;
    };
    let frontier = await listLevel('folders', FOLDERS_BASE, '', []);
    for (let depth = 0; frontier.length > 0 && depth < FOLDER_DEPTH_MAX; depth += 1) {
      out.push(...frontier);
      const next: Listed[] = [];
      for (const e of frontier) {
        if (e.folder.children > 0) next.push(...await listLevel('folder-children', childFoldersBase(e.folder.id), e.path, e.segments));
      }
      frontier = next;
    }
    return out;
  }

  async function listContainers(): Promise<MailContainerListDto> {
    // Today's Promise.all: the root listing first, then the six well-known reads in role order, all started at once.
    const [all, roles] = await Promise.all([
      allFolders(),
      Promise.all(GRAPH_ROLES.map(async (r) => {
        const wk = wellKnownName(r);
        if (wk === null) throw internal();
        return { role: r, found: await wellKnown(wk) };
      })),
    ]);
    const roleOf = new Map<string, MailRole>();
    for (const x of roles) if (x.found !== null) roleOf.set(x.found.id, x.role);
    const list: MailContainerDto[] = [];
    for (const e of all) {
      const local = listedLocal(e.folder.id);
      if (local === null) {
        h.log.event('skip_malformed', { route: e.route, reason: 'malformed' });
        continue;
      }
      list.push(remember(listedContainer(e, local, roleOf.get(e.folder.id) ?? null), folderUrlPart(e.folder.id)));
    }
    return list;
  }

  async function byRole(wk: string, role: MailRole): Promise<MailContainerDto | null> {
    const found = await wellKnown(wk);
    return found === null ? null : remember(roleContainer(wk, found.displayName, role), wk);
  }

  async function resolveContainer(ref: MailContainerRef): Promise<MailContainerDto> {
    const want = wantedOf(ref);
    if (want.kind === 'local') {
      const hit = memo.get(want.local);
      if (hit === undefined) throw new BridgeError('not_found');
      return hit.container;
    }
    if (want.kind === 'role') {
      const wk = wellKnownName(want.role);
      const role = roleKeyword(want.role);
      if (wk === null || role === null) throw internal();
      const c = await byRole(wk, role);
      if (c === null) throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
      return c;
    }
    // Today's resolveFolder: a role keyword (trimmed, any case) → its well-known folder; else the folder walk and the path,
    // exactly, then case-insensitively (the argument untrimmed).
    const role = roleKeyword(want.text);
    if (role !== null) {
      const wk = wellKnownName(role);
      if (wk === null) throw internal();
      const c = await byRole(wk, role);
      if (c === null) throw new BridgeError('not_found', { field: want.field });
      return c;
    }
    const all = await allFolders();
    const folder = want.text;
    const hit = all.find((e) => e.path === folder) ?? all.find((e) => e.path.toLowerCase() === folder.toLowerCase());
    if (hit === undefined) throw new BridgeError('not_found', { field: want.field });
    // The URL part first, as today's resolveFolder built it: an id encodeURIComponent cannot encode (a lone surrogate)
    // fails here exactly as it did today (a URIError, which the checked connector turns into internal with its line).
    const urlPart = folderUrlPart(hit.folder.id);
    const local = listedLocal(hit.folder.id);
    if (local === null) throw internal();
    return remember(listedContainer(hit, local, null), urlPart);
  }

  async function search(q: MailQuery, page: MailPageRequest): Promise<MailSearchPageDto> {
    const entry = memo.get(q.container);
    if (entry === undefined) throw internal();
    let token: string | null = null;
    if (page.position !== null) {
      const { f, t } = page.position as { readonly f?: unknown; readonly t?: unknown };
      if (f !== q.container || !(isSkipToken(t) || isSkip(t))) throw internal();
      token = t;
    }
    const unreadOnly = q.unreadOnly === true;
    const flaggedOnly = q.flaggedOnly === true;
    const { path, clientFilter } = searchPath(entry.urlPart, {
      from: q.from, to: q.to, subject: q.subject, text: q.text, since: q.since, before: q.before, unreadOnly, flaggedOnly, limit: page.limit,
    }, token);
    const body = await getJson('messages-list', path);
    const items: MailEnvelopeDto[] = [];
    const value = body.value;
    for (const v of Array.isArray(value) ? value : []) {
      if (!isJsonObject(v)) continue;
      const gid = strOrNull(v.id);
      if (gid === null || !isGraphId(gid)) continue;
      // Today the legacy id is made here, before the client filter: a short id fails the whole search (LEGACY_ID_MIN).
      if (gid.length < LEGACY_ID_MIN) throw internal();
      const flags = flagsOf(v);
      if (clientFilter && ((unreadOnly && flags.seen) || (flaggedOnly && !flags.flagged))) continue;
      items.push({
        local: asLocal(gid),
        containers: [q.container],
        containerName: entry.container.fullName,
        receivedAt: isoOrNull(v.receivedDateTime),
        flags,
        sizeBytes: sizeOf(v),
        hasAttachments: typeof v.hasAttachments === 'boolean' ? v.hasAttachments : null,
        snippet: q.includeSnippets && typeof v.bodyPreview === 'string' ? { kind: 'text', text: v.bodyPreview } : null,
        addresses: { from: oneAddress(v.from), to: rawAddressesOf(v.toRecipients), cc: rawAddressesOf(v.ccRecipients) },
        subject: strOrNull(v.subject),
        headersDecoded: true,
      });
      if (items.length >= page.limit) break;
    }
    const t = pageTokenOf(body['@odata.nextLink']);
    return { items, next: t === null ? null : { f: q.container, t } };
  }

  /** Raw MIME of a message ≤ fullParseMaxBytes (route message-raw, 4 MiB); null when it turns out larger: a too_large of
   *  any origin (the egress cap, or a 413 after its status line). */
  async function rawMessage(gid: string): Promise<Uint8Array | null> {
    try {
      const res = await send('message-raw', messageRawPath(gid));
      if (!isSuccess(res)) throw statusFailure('message-raw', res);
      return res.body;
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'too_large') return null;
      throw e;
    }
  }

  async function fetchMessage(id: LocalId, o: MailFetchOptions): Promise<MailFetchedDto> {
    if (!isGraphId(id)) throw internal();
    const mode = o.mode;
    if (mode !== 'get' && mode !== 'attachment') throw internal();
    // Today's messageMeta: the metadata, then the parent folder's name (also in attachment mode, where it goes unused).
    const meta = await getJson('message-meta', messageMetaPath(id));
    let containerName: string | null = null;
    const parent = strOrNull(meta.parentFolderId);
    if (parent !== null && isGraphId(parent)) {
      try {
        const f = await getJson('folder-get', folderGetPath(parent));
        if (typeof f.displayName === 'string') containerName = f.displayName;
      } catch (e) {
        if (!(e instanceof BridgeError) || e.code !== 'not_found') throw e;
      }
    }
    const size = sizeOf(meta);
    if (mode === 'attachment') {
      // As for iCloud: attachments of messages over 4 MiB are not read at all.
      if (size !== null && !isFullParse(size)) throw tooLargeToRead();
      const raw = await rawMessage(id);
      if (raw === null) throw tooLargeToRead();
      return { mode: 'attachment', bytes: raw, sizeBytes: size ?? raw.byteLength };
    }
    const summary = { containerName, receivedAt: isoOrNull(meta.receivedDateTime), flags: flagsOf(meta) };
    const raw = size === null || isFullParse(size) ? await rawMessage(id) : null;
    if (raw !== null) return { mode: 'linked', form: 'raw', bytes: raw, providerSize: size, summary };
    // Large message: headers and body from the structured form; attachments listed, not readable.
    const full = await getJson('message-meta', messageFullPath(id));
    const atts = await getJson('attachments', attachmentsPath(id));
    const listed = headerListOf(full.internetMessageHeaders);
    const transportHeaders = listed.length > 0;
    const b = isJsonObject(full.body) ? full.body : null;
    const attValue = atts.value;
    const attachments: { filename: string | null; mimeType: string; sizeBytes: number; inline: boolean }[] = [];
    for (const x of Array.isArray(attValue) ? attValue : []) {
      if (!isJsonObject(x)) continue;
      if (attachments.length >= REBUILT_ATTACHMENTS_MAX) break;
      // A non-finite size (JSON 1e999) is 0, as synthesizeAndParse would make it.
      const n = x.size;
      attachments.push({
        filename: strOrNull(x.name), mimeType: strOrNull(x.contentType) ?? 'application/octet-stream',
        sizeBytes: typeof n === 'number' && Number.isFinite(n) ? n : 0, inline: x.isInline === true,
      });
    }
    return {
      mode: 'linked',
      form: 'rebuilt',
      rebuilt: {
        headers: keptHeaders(listed),
        transportHeaders,
        structured: transportHeaders ? null : {
          from: oneAddress(full.from), to: rawAddressesOf(full.toRecipients), cc: rawAddressesOf(full.ccRecipients),
          bcc: rawAddressesOf(full.bccRecipients), replyTo: rawAddressesOf(full.replyTo), subject: strOrNull(full.subject),
          messageId: strOrNull(full.internetMessageId), receivedAt: isoOrNull(full.receivedDateTime),
        },
        body: b !== null && typeof b.content === 'string' ? { kind: b.contentType === 'html' ? 'html' : 'text', content: b.content } : null,
        attachments,
      },
      providerSize: size,
      summary,
    };
  }

  return Object.freeze({ listContainers, resolveContainer, search, fetchMessage });
}

/** The sender as zero or one raw address. */
function oneAddress(v: unknown): { readonly name: string | null; readonly address: string }[] {
  const a = rawAddressOf(v);
  return a === null ? [] : [a];
}

/** The Graph connector: its declaration (by identity) and this code. No capability probe: the declaration's base list. */
export const graphMailConnector = defineConnector(graphMail, {
  capabilities: async () => graphMail.baseCapabilities.slice(),
  create: (h) => createGraphMail(h),
});
