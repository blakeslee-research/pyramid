// The Microsoft Graph mail connector (GATEWAY-CONTRACTS C§3; D4c-mail-3 "linked mail, enforcing", recorded as built in
// C§21.1, C§21.3 A-M9 and A-M12, C§21.4 and C§21.6; S2 writes). A Microsoft account's folders, one search page, one
// message, one message's raw bytes for an attachment or for a reply's original, and (S2) the writes: read and flag state,
// moves (trash is a move to Deleted Items, archive a move to the `archive` well-known folder) and drafts, over the
// declaration's routes (./manifest.ts) and nothing else.
//
// WRITES (S2). `update`: one id at a time, in order: a PATCH of `isRead` and/or the nested `flag` when the change has them
// (route message-flags), then, when a destination is set, a move with `{destinationId}` (route message-move): a
// well-known name (inbox, archive, deleteditems, junkemail) or an opaque folder id, never Drafts, Sent Items or Outbox.
// `newLocal` is the `id` of the move's 201 answer (null without a move). A 400 or 404 on the first move to `archive` (a
// mailbox without the One-Click Archive folder: whether personal Outlook.com mailboxes have it is UNCONFIRMED), whether
// the vault threw it (not_found, unsupported{m365_rejected}: the production path) or it came back as an answer, is
// unsupported{folder_role_missing} for the whole call (review finding C-5). `saveDraft`: the base64 MIME of the
// DRAFT-mode message composed in this call (route draft-create; a send-mode message is refused before any request);
// local = the 201 answer's id. Sends are not here: the
// core's graph-sendmail recipe (src/gateway/rest-send.ts) sends, and a connector never receives a send-mode message.
// `threadRef` is not implemented: the MIME In-Reply-To and References headers are sent, and whether Outlook threads such
// a message into the original's conversation is UNCONFIRMED. Write statuses (the connector's layer of the two-layer
// mapping; the vault below maps first, and an error it throws reaches here by identity): 409/412 → conflict; a 5xx on
// draft-create or a move → outcome_unknown, as is a network failure or timeout there; everything else as the read
// statuses (linkedStatusError). Role hints: a destination typed by path (field moveTo) is resolved with the six
// well-known reads beside the walk, so a folder that IS Drafts or Sent Items carries its role and the category refuses it;
// a listed folder that holds several roles carries the earlier ones as roleHints. That resolution and a write's FRESH
// listing also read the well-known Outbox afterwards (review finding C-3), whose folder takes the role `outbox`, protected
// like Drafts and Sent; a read never reads it (its requests are today's).
//
// WHAT IT IS. The provider logic of the old Graph service (src/linked/graph.ts before it became a facade), MOVED: the
// folder walk (allFolders, breadth first, its request and folder bounds, the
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
import type { ComposedMessage, ConnectorHandles, HttpMethod, HttpResponse, LocalId } from '../../gateway/contract';
import type {
  MailAppendedDto, MailAppendOptions, MailChange, MailConnector, MailContainerDto, MailContainerListDto, MailContainerRef,
  MailDescribeDto, MailDescribeItemDto, MailDescribeOptions,
  MailEnvelopeDto, MailFetchedDto, MailFetchOptions, MailListOptions, MailPageRequest, MailQuery, MailRole, MailSearchPageDto,
  MailUpdateOptions, MailUpdateOutcomeDto, MailUpdateResultDto,
} from '../../categories/mail/dto';
import { mapLimit } from '../../protocols/mailrest/common';
import { isFullParse } from '../../protocols/mime/parse';
import {
  attachmentsPath, childFoldersBase, createdIdOf, draftMimeBody, flagsBody, flagsOf, FOLDER_DEPTH_MAX, folderGetPath, folderOf,
  folderPagePath, FOLDERS_BASE, folderUrlPart, GRAPH_DRAFT_CREATE_PATH, GRAPH_FOLDER_REQUESTS_MAX, GRAPH_FOLDERS_MAX, GRAPH_OUTBOX_WELL_KNOWN, GRAPH_ROLES,
  headerListOf, isGraphId, isJsonObject, isoOrNull, isSkip, isSkipToken, keptHeaders, listedLocal, messageDescribePath, messageFlagsPath,
  messageFullPath, messageMetaPath, messageMovePath, messageRawPath, moveBody, moveDestinationOf, pageTokenOf, parseJsonObject,
  rawAddressesOf, rawAddressOf, rebuiltPagePath, roleKeyword, searchPath, sizeOf, strOrNull, unsearchableTerm, wellKnownName, wellKnownPath,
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
type GraphRoute = 'folders' | 'folder-children' | 'well-known' | 'folder-get' | 'messages-list' | 'message-meta' | 'message-raw' | 'attachments'
  | 'draft-create' | 'message-move' | 'message-flags';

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

/** A listed (or path-resolved) folder as a container. `hints`: the folder's other roles (S2 role hints). */
function listedContainer(e: Listed, local: string, role: MailRole | null, hints: readonly MailRole[] = []): MailContainerDto {
  return {
    local: asLocal(local), name: e.folder.displayName, fullName: e.path, path: [...e.segments], kind: 'folder', role, roleHints: [...hints],
    selectable: true, messages: e.folder.total, unseen: e.folder.unread, ...(e.folder.searchFolder === true ? { searchFolder: true as const } : {}),
  };
}

/** The roles a folder id holds from the well-known reads, in role order (the last one is its role, the earlier ones its
 *  role hints: the role map keeps the last role found, as the read code always has). */
function rolesById(found: readonly { readonly role: MailRole; readonly found: { readonly id: string } | null }[]): Map<string, MailRole[]> {
  const out = new Map<string, MailRole[]>();
  for (const x of found) {
    if (x.found === null) continue;
    const list = out.get(x.found.id) ?? [];
    if (!list.includes(x.role)) list.push(x.role);
    out.set(x.found.id, list);
  }
  return out;
}

/** The role (last) and role hints (the others) of a folder id. */
function roleAndHints(roles: Map<string, MailRole[]>, id: string): { readonly role: MailRole | null; readonly hints: readonly MailRole[] } {
  const list = roles.get(id) ?? [];
  return { role: list.at(-1) ?? null, hints: list.slice(0, -1) };
}

/** The container local a write names (`{local}`, plain data the category built), else null. */
function targetLocal(t: unknown): string | null {
  if (t === null || typeof t !== 'object') return null;
  const { local } = t as { readonly local?: unknown };
  return typeof local === 'string' ? local : null;
}

/**
 * The one destination local of an update: `change.moveTo`, else (remove's per-source form) the single value of
 * `o.destinations`. A Graph id names no source container, so the per-source form is accepted only when every entry names
 * the same destination, or every entry is null (no move); a mix is a category bug (internal). Null: no move.
 */
function destinationLocal(change: MailChange, o: MailUpdateOptions | undefined): string | null {
  const { moveTo } = change as { readonly moveTo?: unknown };
  if (moveTo !== undefined) {
    const local = targetLocal(moveTo);
    if (local === null) throw internal();
    return local;
  }
  const { destinations } = (o ?? {}) as { readonly destinations?: unknown };
  if (destinations === undefined) return null;
  if (destinations === null || typeof destinations !== 'object') throw internal();
  let chosen: string | null | undefined;
  for (const [, v] of Object.entries(destinations)) {
    const local = v === null ? null : targetLocal(v);
    if (v !== null && local === null) throw internal();
    if (chosen !== undefined && chosen !== local) throw internal();
    chosen = local;
  }
  return chosen ?? null;
}

/** The kind of a write failure the connector maps itself (the connector's layer; see the header). */
function isUnknownTransportFailure(e: unknown): boolean {
  if (!(e instanceof BridgeError) || e.code !== 'upstream_unavailable') return false;
  const { reason } = e.detail as { readonly reason?: unknown };
  return reason === 'network' || reason === 'timeout';
}

/** What a move to `archive` answers when the mailbox has no such folder: not_found (a 404 or 410) or
 *  unsupported{m365_rejected} (a 400), as the vault throws them and as writeFailure maps a returned answer (C-5). */
function isArchiveMissing(e: unknown): boolean {
  if (!(e instanceof BridgeError)) return false;
  if (e.code === 'not_found') return true;
  const { reason } = e.detail as { readonly reason?: unknown };
  return e.code === 'unsupported' && reason === 'm365_rejected';
}

/** The data form of an update's first fatal error: its code when a connector may raise it, with no detail (a core
 *  error's detail may lie outside the connector vocabulary; the per-id results carry the code). */
function fatalData(e: BridgeError): MailUpdateOutcomeDto['firstFatal'] {
  const c = e.code;
  const code = c === 'conflict' || c === 'rate_limited' || c === 'too_large' || c === 'unsupported' || c === 'upstream_auth_failed'
    || c === 'internal' ? c : 'upstream_unavailable';
  return { code, detail: {} };
}

/** A role-resolved folder (the well-known read) as a container: no counts. */
function roleContainer(wk: string, displayName: string, role: MailRole): MailContainerDto {
  return {
    local: asLocal(`wk:${wk}`), name: displayName, fullName: displayName, path: [displayName], kind: 'folder', role, roleHints: [],
    selectable: true, messages: null, unseen: null,
  };
}

/** One message's envelope in the decoded form, from its JSON object, as the message list shows it: the one builder of
 *  `search` and `describe`. */
function listedEnvelope(gid: string, v: Record<string, unknown>, at: { readonly folder: LocalId; readonly name: string },
  flags: MailEnvelopeDto['flags'], withSnippet: boolean): MailEnvelopeDto {
  return {
    local: asLocal(gid),
    containers: [at.folder],
    containerName: at.name,
    receivedAt: isoOrNull(v.receivedDateTime),
    flags,
    sizeBytes: sizeOf(v),
    hasAttachments: typeof v.hasAttachments === 'boolean' ? v.hasAttachments : null,
    snippet: withSnippet && typeof v.bodyPreview === 'string' ? { kind: 'text', text: v.bodyPreview } : null,
    addresses: { from: oneAddress(v.from), to: rawAddressesOf(v.toRecipients), cc: rawAddressesOf(v.ccRecipients) },
    subject: strOrNull(v.subject),
    headersDecoded: true,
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

  /**
   * Today's Promise.all: the root listing first, then the six well-known reads in role order, all started at once.
   * S2 (review finding C-3), `withOutbox` (a write's fresh listing and a move destination typed by path, never a read):
   * THEN, once those settled, one more well-known read, Outbox, whose folder takes the role `outbox` (the last role found,
   * so protected like Drafts and Sent: the category refuses a move into it and destinationIdOf refuses it too). Started
   * after the seven, so the read fan-out and its order are unchanged.
   */
  async function foldersWithRoles(withOutbox = false): Promise<{ readonly all: Listed[]; readonly roles: Map<string, MailRole[]> }> {
    const [all, found] = await Promise.all([
      allFolders(),
      Promise.all(GRAPH_ROLES.map(async (r) => {
        const wk = wellKnownName(r);
        if (wk === null) throw internal();
        return { role: r, found: await wellKnown(wk) };
      })),
    ]);
    // Outbox last, so its role is the folder's role (the role map keeps the last role found) and any earlier one a hint.
    const outbox = withOutbox ? await wellKnown(GRAPH_OUTBOX_WELL_KNOWN) : null;
    return { all, roles: rolesById([...found, { role: 'outbox' as const, found: outbox }]) };
  }

  async function listContainers(o?: MailListOptions): Promise<MailContainerListDto> {
    // Only a write's FRESH listing reads Outbox (a read never asks for one fresh: its requests stay today's).
    const { fresh } = (o ?? {}) as { readonly fresh?: unknown };
    const { all, roles } = await foldersWithRoles(fresh === true);
    const list: MailContainerDto[] = [];
    for (const e of all) {
      const local = listedLocal(e.folder.id);
      if (local === null) {
        h.log.event('skip_malformed', { route: e.route, reason: 'malformed' });
        continue;
      }
      const { role, hints } = roleAndHints(roles, e.folder.id);
      list.push(remember(listedContainer(e, local, role, hints), folderUrlPart(e.folder.id)));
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
    // A search folder (field `folder`) is resolved exactly as today: the walk alone, no role. A move's destination (field
    // `moveTo`, S2) is resolved with the six well-known reads beside the walk, so a folder that IS Drafts, Sent Items or
    // another role folder carries that role (and its role hints) and the category's protection sees it.
    const withRoles = want.field === 'moveTo';
    const { all, roles } = withRoles ? await foldersWithRoles(true) : { all: await allFolders(), roles: new Map<string, MailRole[]>() };
    const folder = want.text;
    const hit = all.find((e) => e.path === folder) ?? all.find((e) => e.path.toLowerCase() === folder.toLowerCase());
    if (hit === undefined) throw new BridgeError('not_found', { field: want.field });
    // The URL part first, as today's resolveFolder built it: an id encodeURIComponent cannot encode (a lone surrogate)
    // fails here exactly as it did today (a URIError, which the checked connector turns into internal with its line).
    const urlPart = folderUrlPart(hit.folder.id);
    const local = listedLocal(hit.folder.id);
    if (local === null) throw internal();
    const { role: hitRole, hints } = roleAndHints(roles, hit.folder.id);
    return remember(listedContainer(hit, local, hitRole, hints), urlPart);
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
    if (unsearchableTerm(q) !== null) throw new BridgeError('unsupported', { reason: 'search_criteria' });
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
      items.push(listedEnvelope(gid, v, { folder: q.container, name: entry.container.fullName }, flags, q.includeSnippets));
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

  /**
   * S2: the original of a reply or forward (mode 'original'): the raw MIME read alone (route message-raw, GET
   * /v1.0/me/messages/{id}/$value), handed to the core only. A message larger than LIMITS.fullParseMaxBytes (the route's
   * 4 MiB cap, or a 413) → too_large{limit}; a message that is gone → not_found{field} for the input it came from.
   */
  async function original(id: string, field: 'replyToId' | 'forwardId'): Promise<MailFetchedDto> {
    let raw: Uint8Array | null;
    try {
      raw = await rawMessage(id);
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'not_found') throw new BridgeError('not_found', { field });
      throw e;
    }
    if (raw === null) throw tooLargeToRead();
    return { mode: 'original', bytes: raw, sizeBytes: raw.byteLength };
  }

  async function fetchMessage(id: LocalId, o: MailFetchOptions): Promise<MailFetchedDto> {
    if (!isGraphId(id)) throw internal();
    const mode = o.mode;
    if (mode === 'original') {
      const { field } = o as { readonly field?: unknown };
      if (field !== 'replyToId' && field !== 'forwardId') throw internal();
      return original(id, field);
    }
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

  /**
   * One message as the message list shows it (route message-meta). The container is its parent folder, named when this
   * call has listed it (no request is made for a name). A 404 or 410 is the absent message, with no status line; every
   * other failure is thrown.
   */
  async function describeOne(id: LocalId, withSnippet: boolean): Promise<MailDescribeItemDto> {
    const res = await send('message-meta', messageDescribePath(id));
    if (res.status === 404 || res.status === 410) return { local: id, found: false, error: 'not_found' };
    if (!isSuccess(res)) throw statusFailure('message-meta', res);
    const body = parseJsonObject(res.body);
    if (body === null || strOrNull(body.id) === null) throw malformed();
    // No parent folder, or one that has no local: the message's folder rules could not be judged.
    const parent = strOrNull(body.parentFolderId);
    const folder = parent === null ? null : listedLocal(parent);
    if (folder === null) throw malformed();
    const at = { folder: asLocal(folder), name: memo.get(folder)?.container.fullName ?? '' };
    return { local: id, found: true, envelope: listedEnvelope(id, body, at, flagsOf(body), withSnippet) };
  }

  /** The messages named by `ids` as the message list shows them (the mail filter's read), one GET each. */
  async function describe(ids: readonly LocalId[], o: MailDescribeOptions): Promise<MailDescribeDto> {
    const { snippets } = o as { readonly snippets?: unknown };
    if (typeof snippets !== 'boolean') throw internal();
    // Every id is checked before the first request.
    for (const id of ids) if (!isGraphId(id)) throw internal();
    return { items: await mapLimit(ids, KIT_LIMITS.linkedConcurrency, (id) => describeOne(id, snippets)) };
  }

  // ---- S2 writes ----

  /** One write request: the route's method, the path, and the body (none for an empty route). */
  async function sendWrite(route: GraphRoute, method: HttpMethod, path: string, body: string): Promise<HttpResponse> {
    return h.http({ route, method, path, body });
  }

  /**
   * The connector's layer of the write status mapping (the vault below maps first): the `status` event, then 409/412 →
   * conflict; a 5xx on a non-idempotent POST (`unknown`: draft-create, move) → outcome_unknown; anything else as a read
   * (linkedStatusError: 400 unsupported{m365_rejected}, 401 upstream_auth_failed{linked_auth}, 403
   * upstream_auth_failed{linked_forbidden}, 404/410 not_found, 413 too_large, 429 rate_limited{m365_throttled}, other
   * upstream_unavailable{m365_status}).
   */
  function writeFailure(route: GraphRoute, res: HttpResponse, unknown: boolean): BridgeError {
    h.log.event('status', { route, status: res.status });
    const s = res.status;
    if (s === 409 || s === 412) return new BridgeError('conflict');
    if (unknown && s >= 500 && s <= 599) return new BridgeError('outcome_unknown');
    return linkedStatusError('m365', s, res.headers['retry-after'] ?? null);
  }

  /** A non-idempotent POST: a network failure or timeout below the handle leaves its outcome unknown. */
  async function postOnce(route: GraphRoute, path: string, body: string): Promise<HttpResponse> {
    try {
      return await sendWrite(route, 'POST', path, body);
    } catch (e) {
      if (isUnknownTransportFailure(e)) throw new BridgeError('outcome_unknown');
      throw e;
    }
  }

  /** PATCH of read and flag state (idempotent). */
  async function patchFlags(gid: string, body: string): Promise<void> {
    const res = await sendWrite('message-flags', 'PATCH', messageFlagsPath(gid), body);
    if (!isSuccess(res)) throw writeFailure('message-flags', res, false);
  }

  /**
   * A move; the moved message's id from the 201 answer (null when the answer carries none). S2 (review finding C-5): a
   * move to `archive` that Graph answers "not found" or "rejected" while NO move to it has succeeded yet in this update
   * (`archiveUntried`) means the mailbox has no One-Click Archive folder (UNCONFIRMED for personal accounts):
   * unsupported{folder_role_missing}, which update raises for the whole call (nothing has succeeded) and the remove
   * operation turns into its "set removal to Trash" refusal. Both forms are mapped: the vault's own error (it throws
   * not_found for a 404 and unsupported{m365_rejected} for a 400 before this code sees any response, the production path),
   * and a non-2xx answer handed back as a response (writeFailure gives the same two errors), so no branch is dead.
   */
  async function moveOne(gid: string, destinationId: string, archiveUntried: boolean): Promise<string | null> {
    let res: HttpResponse;
    try {
      res = await postOnce('message-move', messageMovePath(gid), moveBody(destinationId));
      if (!isSuccess(res)) throw writeFailure('message-move', res, true);
    } catch (e) {
      if (destinationId === 'archive' && archiveUntried && isArchiveMissing(e)) throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
      throw e;
    }
    return createdIdOf(parseJsonObject(res.body));
  }

  /** The destinationId of the update's destination container, or null without one. Drafts, Sent Items, every other
   *  well-known name and any container this call resolved as a protected one are refused (internal: the category checks
   *  protection first, so reaching here is a category bug). */
  function destinationIdOf(local: string | null): string | null {
    if (local === null) return null;
    const hit = memo.get(local);
    if (hit !== undefined) {
      const c = hit.container;
      for (const r of ['drafts', 'sent', 'outbox', 'system'] as const) if (c.role === r || c.roleHints.includes(r)) throw internal();
    }
    const d = moveDestinationOf(local);
    if (d === null) throw internal();
    return d;
  }

  async function update(ids: readonly LocalId[], change: MailChange, o?: MailUpdateOptions): Promise<MailUpdateOutcomeDto> {
    const { markRead, flagged } = change as { readonly markRead?: unknown; readonly flagged?: unknown };
    const patch = flagsBody({
      ...(typeof markRead === 'boolean' ? { markRead } : {}),
      ...(typeof flagged === 'boolean' ? { flagged } : {}),
    });
    const destinationId = destinationIdOf(destinationLocal(change, o));
    if (patch === null && destinationId === null) throw internal();
    // Every id is checked before the first request, so a malformed one never leaves the batch half done.
    for (const id of ids) if (!isGraphId(id)) throw internal();
    const results: MailUpdateResultDto[] = [];
    let firstFatal: MailUpdateOutcomeDto['firstFatal'] = null;
    let succeeded = false;
    // Once an id fails with anything but not_found, no further request is sent: every later id fails with that code (or
    // upstream_unavailable after an unknown outcome, since those were never tried).
    let stopped: string | null = null;
    // A move to `archive` has succeeded in this update (then a later "not found" is that message's own, never the folder's).
    let archiveMoved = false;
    for (const id of ids) {
      if (stopped !== null) {
        results.push({ local: id, ok: false, newLocal: null, error: stopped as MailUpdateResultDto['error'] });
        continue;
      }
      try {
        if (patch !== null) await patchFlags(id, patch);
        const moved = destinationId === null ? null : await moveOne(id, destinationId, !archiveMoved);
        if (destinationId !== null) archiveMoved = true;
        results.push({ local: id, ok: true, newLocal: moved === null ? null : asLocal(moved), error: null });
        succeeded = true;
      } catch (e) {
        if (!(e instanceof BridgeError)) throw e;
        if (e.code === 'not_found') {
          results.push({ local: id, ok: false, newLocal: null, error: 'not_found' });
          continue;
        }
        if (e.code === 'outcome_unknown') {
          results.push({ local: id, ok: false, newLocal: null, error: 'outcome_unknown' });
          stopped = 'upstream_unavailable';
          continue;
        }
        // Nothing has succeeded and nothing is unknown: the error itself, by identity (a core error keeps its detail).
        if (!succeeded && !results.some((r) => r.error === 'outcome_unknown')) throw e;
        results.push({ local: id, ok: false, newLocal: null, error: e.code });
        firstFatal = fatalData(e);
        stopped = e.code;
      }
    }
    return { results, firstFatal };
  }

  async function saveDraft(m: ComposedMessage, _o: MailAppendOptions): Promise<MailAppendedDto> {
    // Graph saves a created message in Drafts itself; the container the category resolved is not named in the request.
    const { mode, bytes } = m as { readonly mode?: unknown; readonly bytes?: unknown };
    if (mode !== 'draft' || !(bytes instanceof Uint8Array)) throw internal();
    const res = await postOnce('draft-create', GRAPH_DRAFT_CREATE_PATH, draftMimeBody(bytes));
    if (!isSuccess(res)) throw writeFailure('draft-create', res, true);
    const id = createdIdOf(parseJsonObject(res.body));
    return { local: id === null ? null : asLocal(id) };
  }

  return Object.freeze({ listContainers, resolveContainer, search, fetchMessage, update, saveDraft, describe });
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
