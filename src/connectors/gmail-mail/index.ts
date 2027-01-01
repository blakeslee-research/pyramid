// The Gmail mail connector (GATEWAY-CONTRACTS C§3, C§6.2; the mail connector interface of src/categories/mail/dto.ts):
// Gmail (gmail.com and Google Workspace) through the Gmail API v1, over its declaration ./manifest (one bearer endpoint,
// read routes labels, label, messages-list, message, message-raw, message-thread; S2 write routes message-modify,
// message-trash, draft-create).
//
// WRITES (S2). `update`: one `modify` per id (route message-modify) with the label changes the change asks for (read and
// unread are UNREAD, the flag is STARRED; a move to a user label adds it and removes INBOX, a move to the Inbox adds
// INBOX, archive removes INBOX), then, for a move to Trash, POST trash (route message-trash, no body). Spam, Sent, Drafts
// and every other system label are never a destination (unsupported{move_unavailable} before any request), and nothing is
// ever deleted or untrashed. Ids do not change, so `newLocal` is the id itself. Archive is the virtual container
// `~archive` (resolveContainer({role:'archive'}): Gmail has no archive label; archived mail is All Mail without INBOX).
// `saveDraft`: drafts.create (route draft-create) with the base64url of the DRAFT-mode message composed in this call and,
// for a reply, the thread the category recorded (`MailAppendOptions.threadRef`, read as an own data property); local =
// the created draft's message id. `threadRef`: the minimal read of the original (route message-thread) for its threadId.
// Sends are not here: the core's gmail-send recipe (src/gateway/rest-send.ts) sends, and a connector never receives a
// send-mode message. Write statuses (the connector's layer of the two-layer mapping; the vault below maps first, and an
// error it throws reaches here by identity): 409/412 → conflict; a 5xx on drafts.create → outcome_unknown, as is a
// network failure or timeout there (modify and trash are idempotent: upstream_unavailable); everything else as the read
// statuses (linkedStatusError).
//
// WHAT IT IS. The provider work of the old linked Gmail service (src/linked/gmail.ts at commit 20dd784) MOVED here: the
// label list and its system-label filter, the per-label count reads
// (the first 50 labels, five at a time, each only while more than 5 s remain), folder resolution in today's order, the
// message-id page with today's query terms and the per-hit metadata reads (five at a time, a deleted hit skipped), the
// minimal read and then the raw form (or, for a large message, the full form) of mail_get, and the raw read of
// mail_get_attachment. Every request is today's: the same path, query string and order, on the route whose response limit
// is today's per-call cap (`message` 2 MiB for minimal and metadata, `message-raw` 6 MiB for raw and full). Statuses are
// today's vault mapping: a `status` log event (rendered by the core as the vault's own `upstream … reason status` line)
// then linkedStatusError, at every site that logged today; the "absent" sites (a label's counts, a per-hit metadata read)
// answer 404 and 410 with nothing, without a line, as today. A malformed JSON answer (the vault's non-fatal parse) and a
// raw form that is not base64url are upstream_unavailable{gmail_malformed}. The pure pieces live in
// src/protocols/mailrest/gmail.ts.
//
// WHAT IT IS NOT. No policy, quota or capability check; no untrusted text and no presentation (results are raw strings
// and bytes: the header block, Gmail's still HTML-escaped snippet, the message bytes, the rebuilt message's inputs); no id
// beyond this connector's own locals (a message: the hex Gmail id; a container: the label id, or `*` for All Mail); no
// token (the handle and the vault beneath it hold it); no retry (the vault's). The `archive` folder's explanation is the
// category's: asked for it anyway, this connector answers not_found for the field without a request. No module-level state:
// the per-call memo (the label list, the containers returned) lives in one create(h) call.
import { asLocal, BridgeError, defineConnector, KIT_LIMITS, linkedStatusError } from '../../gateway/kit';
import type { ComposedMessage, ConnectorHandles, ConnectorImpl, HttpResponse, LocalId, MailCapability } from '../../gateway/contract';
import type {
  MailAppendedDto, MailAppendOptions, MailChange, MailConnector, MailContainerDto, MailContainerListDto, MailContainerRef,
  MailDescribeDto, MailDescribeItemDto, MailDescribeOptions,
  MailEnvelopeDto, MailFetchedDto, MailFetchOptions, MailListOptions, MailPageRequest, MailQuery, MailSearchPageDto,
  MailUpdateOptions, MailUpdateOutcomeDto, MailUpdateResultDto, ThreadRefDto,
} from '../../categories/mail/dto';
import { mapLimit } from '../../protocols/mailrest/common';
import {
  ALL_MAIL, decodeGmailB64, draftBody, draftMessageIdOf, flagsOf, GMAIL_DRAFTS_PATH, GMAIL_LABELS_PATH, gmailSearchTerms, headerBlock,
  headerList, internalIso, internalIsoOrNull, isGmailId, isJsonObject, isLabelId, isListedSystem, isModifiableLabel, isPageToken,
  keptRebuiltHeaders, labelCountsOf, labelIdsOf, labelPath, labelsOf, locationOf, messageIdsOf, messagePath, messagesListPath,
  metadataPath, modifyBody, modifyPath, nextPageTokenOf, parseGmailJson, roleLabelOf, roleOfLabel, sizeEstimate, stringOrNull,
  threadIdOf, threadPath, trashPath, walkParts, type GmailLabel,
} from '../../protocols/mailrest/gmail';
import { decodeCharset, isFullParse } from '../../protocols/mime/parse';
import { gmailMail } from './manifest';

/** More labels than this (after the system-label filter) → too_large{too_many_folders} (today's literal). */
const LABELS_MAX = 1000;
/** A label's counts are read only while more than this is left before the deadline (today's literal). */
const COUNT_RESERVE_MS = 5_000;
/** All Mail's container local (today's cursor `f` for a search without a label). */
const ALL_MAIL_LOCAL = '*';
/** The most containers one envelope lists (the schema's bound, MAIL_DTO_CAPS.envelopeContainers). */
const ENVELOPE_CONTAINERS_MAX = 50;
/** S2: the virtual archive container's local (a move there removes INBOX); `~` is in no label id, so it names no label. */
const ARCHIVE_LOCAL = '~archive';

const internal = (): BridgeError => new BridgeError('internal');
const malformed = (): BridgeError => new BridgeError('upstream_unavailable', { reason: 'gmail_malformed' });

/** A label as a container (counts null unless given). */
function labelContainer(l: GmailLabel, counts: { readonly messages: number | null; readonly unseen: number | null } | null): MailContainerDto {
  return {
    local: asLocal(l.id), name: l.name, fullName: l.name, path: [l.name], kind: 'label', role: roleOfLabel(l.id), roleHints: [], selectable: true,
    messages: counts === null ? null : counts.messages, unseen: counts === null ? null : counts.unseen,
  };
}

/** A role label resolved with no request: the label id is also its name (today's resolveFolder). */
function roleContainer(label: string): MailContainerDto {
  return {
    local: asLocal(label), name: label, fullName: label, path: [label], kind: 'label', role: roleOfLabel(label), roleHints: [], selectable: true,
    messages: null, unseen: null,
  };
}

function allMailContainer(): MailContainerDto {
  return {
    local: asLocal(ALL_MAIL_LOCAL), name: ALL_MAIL, fullName: ALL_MAIL, path: [ALL_MAIL], kind: 'virtual', role: null, roleHints: [], selectable: true,
    messages: null, unseen: null,
  };
}

/** S2: the archive destination (no label: archived mail is All Mail without INBOX). Not listed and not searchable. */
function archiveContainer(): MailContainerDto {
  return {
    local: asLocal(ARCHIVE_LOCAL), name: 'Archive', fullName: 'Archive', path: ['Archive'], kind: 'virtual', role: 'archive', roleHints: [],
    selectable: false, messages: null, unseen: null,
  };
}

/**
 * A message's containers: the one searched first (none for a read by id), then every other label it carries, listed or
 * not, because the owner's mail filter judges all of them; at most ENVELOPE_CONTAINERS_MAX. A message with no label
 * read by id is in All Mail alone.
 */
function containersOf(searched: LocalId | null, labelIds: readonly string[]): LocalId[] {
  const out: LocalId[] = [];
  if (searched !== null) out.push(searched);
  for (const label of labelIds) {
    if (out.length >= ENVELOPE_CONTAINERS_MAX) break;
    if (isLabelId(label) && !out.includes(asLocal(label))) out.push(asLocal(label));
  }
  if (out.length === 0) out.push(asLocal(ALL_MAIL_LOCAL));
  return out;
}

function isOk(res: HttpResponse): boolean {
  return res.status >= 200 && res.status < 300;
}

/** The container local a write names (`{local}`, plain data the category built), else null. */
function targetLocal(t: unknown): string | null {
  if (t === null || typeof t !== 'object') return null;
  const { local } = t as { readonly local?: unknown };
  return typeof local === 'string' ? local : null;
}

/**
 * The one destination local of an update: `change.moveTo`, else (remove's per-source form) the single value of
 * `o.destinations`. A Gmail id names no source container, so the per-source form is accepted only when every entry names
 * the same destination, or every entry is null (no move); a mix is a category bug (internal). Null: no move.
 */
function destinationLocal(change: MailChange, o: MailUpdateOptions | undefined): string | null {
  const { moveTo } = change as { readonly moveTo?: unknown };
  if (moveTo !== undefined) {
    const local = targetLocal(moveTo);
    if (local === null) throw new BridgeError('internal');
    return local;
  }
  const { destinations } = (o ?? {}) as { readonly destinations?: unknown };
  if (destinations === undefined) return null;
  if (destinations === null || typeof destinations !== 'object') throw new BridgeError('internal');
  let chosen: string | null | undefined;
  for (const [, v] of Object.entries(destinations)) {
    const local = v === null ? null : targetLocal(v);
    if (v !== null && local === null) throw new BridgeError('internal');
    if (chosen !== undefined && chosen !== local) throw new BridgeError('internal');
    chosen = local;
  }
  return chosen ?? null;
}

/** What a move does in Gmail's terms: labels to add and remove, and whether the message then goes to Trash. */
interface GmailMove { readonly add: readonly string[]; readonly remove: readonly string[]; readonly trash: boolean }

/**
 * The Gmail form of a move to the container `local`: Trash → the trash route; the archive container or All Mail → remove
 * INBOX; the Inbox → add INBOX; a user label → add it and remove INBOX. Anything else (Spam, Sent, Drafts, Starred,
 * Important, a category or chat label, an unknown local) → unsupported{move_unavailable}, before any request.
 */
function gmailMoveOf(local: string): GmailMove {
  if (local === 'TRASH') return { add: [], remove: [], trash: true };
  if (local === ARCHIVE_LOCAL || local === ALL_MAIL_LOCAL) return { add: [], remove: ['INBOX'], trash: false };
  if (local === 'INBOX') return { add: ['INBOX'], remove: [], trash: false };
  if (isModifiableLabel(local) && local !== 'UNREAD' && local !== 'STARRED') return { add: [local], remove: ['INBOX'], trash: false };
  throw new BridgeError('unsupported', { reason: 'move_unavailable' });
}

/**
 * True when a move out of Trash, Spam or Drafts left the message there, going by the labels Gmail answered. The connector may
 * not remove TRASH or SPAM (GMAIL_NEVER_MODIFIED_LABELS), and a draft has no INBOX label to take away, so archiving one does
 * nothing. Gmail does not document whether adding a label takes a message out of Trash, so its answer decides.
 */
function stillHeld(dest: string, labels: readonly string[]): boolean {
  if (labels.includes('TRASH') || labels.includes('SPAM')) return true;
  return (dest === ARCHIVE_LOCAL || dest === ALL_MAIL_LOCAL) && labels.includes('DRAFT');
}

/** True for a failure below the handle that leaves a non-idempotent POST's outcome unknown (network failure, timeout). */
function isUnknownTransportFailure(e: unknown): boolean {
  if (!(e instanceof BridgeError) || e.code !== 'upstream_unavailable') return false;
  const { reason } = e.detail as { readonly reason?: unknown };
  return reason === 'network' || reason === 'timeout';
}

/** The data form of an update's first fatal error: its code when a connector may raise it, with no detail (a core
 *  error's detail may lie outside the connector vocabulary; the per-id results carry the code). */
function fatalData(e: BridgeError): MailUpdateOutcomeDto['firstFatal'] {
  const c = e.code;
  const code = c === 'conflict' || c === 'rate_limited' || c === 'too_large' || c === 'unsupported' || c === 'upstream_auth_failed'
    || c === 'internal' ? c : 'upstream_unavailable';
  return { code, detail: {} };
}

function createGmailMail(h: ConnectorHandles<unknown>): MailConnector {
  /** Every container returned in this call, by local (search reads its full name from here). */
  const containers = new Map<string, MailContainerDto>();
  /** The label list, read at most once per call. */
  let labelMemo: GmailLabel[] | null = null;

  function remember(c: MailContainerDto): MailContainerDto {
    containers.set(c.local, c);
    return c;
  }

  /** Today's status rule: the `status` event (the vault's warn line), then the vault's error for that status. */
  function statusFailure(route: string, res: HttpResponse): BridgeError {
    h.log.event('status', { route, status: res.status });
    return linkedStatusError('gmail', res.status, res.headers['retry-after'] ?? null);
  }

  /** Today's getJson: any non-2xx is a status failure, a malformed answer gmail_malformed. */
  async function getJson(route: string, path: string): Promise<Record<string, unknown>> {
    const res = await h.http({ route, method: 'GET', path });
    if (!isOk(res)) throw statusFailure(route, res);
    const body = parseGmailJson(res.body);
    if (body === null) throw malformed();
    return body;
  }

  /** Today's get with notFound 'null' and a lenient parse: 404/410 or a malformed answer → null, with no line. */
  async function getOrAbsent(route: string, path: string): Promise<Record<string, unknown> | null> {
    const res = await h.http({ route, method: 'GET', path });
    if (isOk(res)) return parseGmailJson(res.body);
    if (res.status === 404 || res.status === 410) return null;
    throw statusFailure(route, res);
  }

  async function labels(): Promise<GmailLabel[]> {
    if (labelMemo !== null) return labelMemo;
    const list = labelsOf(await getJson('labels', GMAIL_LABELS_PATH));
    labelMemo = list;
    return list;
  }

  async function listContainers(o?: MailListOptions): Promise<MailContainerListDto> {
    const all = (await labels()).filter((l) => (l.type === 'system' ? isListedSystem(l.id) : true));
    if (all.length > LABELS_MAX) throw new BridgeError('too_large', { reason: 'too_many_folders', limit: LABELS_MAX });
    const counted = o !== undefined && o.counts === true ? all.slice(0, KIT_LIMITS.linkedFolderCountsMax) : [];
    const counts = await mapLimit(counted, KIT_LIMITS.linkedConcurrency, async (l) => {
      if (h.deadlineAt - h.now() < COUNT_RESERVE_MS) return null;
      const b = await getOrAbsent('label', labelPath(l.id));
      return b === null ? null : labelCountsOf(b);
    });
    const out: MailContainerDto[] = [];
    let i = 0;
    for (const l of all) {
      out.push(remember(labelContainer(l, counts.at(i) ?? null)));
      i++;
    }
    out.push(remember(allMailContainer()));
    return out;
  }

  /** A folder argument (today's resolveFolder, the archive keyword aside: the category answers it first). */
  async function resolveRef(ref: string, field: 'folder' | 'moveTo'): Promise<MailContainerDto> {
    const f = ref.trim();
    const role = f.toLowerCase();
    if (role === ALL_MAIL.toLowerCase() || role === 'all') return remember(allMailContainer());
    if (role === 'archive') throw new BridgeError('not_found', { field });
    const roleLabel = roleLabelOf(role);
    if (roleLabel !== null) return remember(roleContainer(roleLabel));
    const all = await labels();
    const hit = all.find((l) => l.name === f) ?? all.find((l) => l.id === f) ?? all.find((l) => l.name.toLowerCase() === role);
    if (hit === undefined) throw new BridgeError('not_found', { field });
    return remember(labelContainer(hit, null));
  }

  async function resolveContainer(ref: MailContainerRef): Promise<MailContainerDto> {
    const r = ref as { readonly role?: unknown; readonly ref?: unknown; readonly field?: unknown; readonly local?: unknown };
    if (typeof r.ref === 'string') {
      if (r.field !== 'folder' && r.field !== 'moveTo') throw internal();
      return resolveRef(r.ref, r.field);
    }
    if (typeof r.role === 'string') {
      // S2: archive is the virtual archive container (no label; a move there removes INBOX).
      if (r.role === 'archive') return remember(archiveContainer());
      const label = roleLabelOf(r.role);
      if (label === null) throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
      return remember(roleContainer(label));
    }
    if (typeof r.local === 'string') {
      const known = containers.get(r.local);
      if (known !== undefined) return known;
      if (r.local === ALL_MAIL_LOCAL) return remember(allMailContainer());
      if (roleOfLabel(r.local) !== null) return remember(roleContainer(r.local));
      throw new BridgeError('not_found');
    }
    throw internal();
  }

  /** One message's envelope (block form) from its metadata answer, with the containers and name the caller gives: the
   *  one builder of `search` and `describe`. */
  function envelopeOf(gid: string, m: Record<string, unknown>, held: LocalId[], containerName: string, withSnippet: boolean): MailEnvelopeDto {
    const payload = m.payload;
    const payloadType = isJsonObject(payload) ? (stringOrNull(payload.mimeType) ?? '').toLowerCase() : '';
    return {
      local: asLocal(gid),
      containers: held,
      containerName,
      receivedAt: internalIsoOrNull(m.internalDate),
      flags: flagsOf(labelIdsOf(m)),
      sizeBytes: sizeEstimate(m.sizeEstimate),
      hasAttachments: payloadType === 'multipart/mixed' ? true : null,
      snippet: withSnippet && typeof m.snippet === 'string' ? { kind: 'text', text: m.snippet } : null,
      headerBlock: headerBlock(headerList(payload)),
    };
  }

  async function search(q: MailQuery, page: MailPageRequest): Promise<MailSearchPageDto> {
    const c = containers.get(q.container);
    if (c === undefined || c.local === ARCHIVE_LOCAL) throw internal();
    const limit = page.limit;
    if (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1 || limit > KIT_LIMITS.mailSearchMax) throw internal();
    let token: string | null = null;
    const position = page.position as { readonly f?: unknown; readonly t?: unknown } | null;
    if (position !== null) {
      if (position.f !== c.local || !isPageToken(position.t)) throw internal();
      token = position.t;
    }
    const labelId = c.local === ALL_MAIL_LOCAL ? null : c.local;
    const body = await getJson('messages-list', messagesListPath(limit, labelId, gmailSearchTerms(q), token));
    const ids = messageIdsOf(body, limit);
    const withSnippet = q.includeSnippets === true;
    const envs = await mapLimit(ids, KIT_LIMITS.linkedConcurrency, async (gid) => {
      const m = await getOrAbsent('message', metadataPath(gid));
      return m === null ? null : envelopeOf(gid, m, containersOf(c.local, labelIdsOf(m)), c.fullName, withSnippet);
    });
    const next = nextPageTokenOf(body);
    return {
      items: envs.filter((e): e is MailEnvelopeDto => e !== null),
      next: next === null ? null : { f: c.local, t: next },
    };
  }

  /**
   * One message as a search shows it: the listing's own metadata read (route message). No searched container, so the
   * containers are its labels and the name is its location label. A 404 or 410 is the absent message, with no status
   * line; every other failure, a malformed answer included, is thrown.
   */
  async function describeOne(gid: LocalId, withSnippet: boolean): Promise<MailDescribeItemDto> {
    const res = await h.http({ route: 'message', method: 'GET', path: metadataPath(gid) });
    if (res.status === 404 || res.status === 410) return { local: gid, found: false, error: 'not_found' };
    if (!isOk(res)) throw statusFailure('message', res);
    const m = parseGmailJson(res.body);
    if (m === null) throw malformed();
    const labelIds = labelIdsOf(m);
    return { local: gid, found: true, envelope: envelopeOf(gid, m, containersOf(null, labelIds), locationOf(labelIds), withSnippet) };
  }

  /** The messages named by `ids` as a search shows them (the mail filter's read), five at a time. */
  async function describe(ids: readonly LocalId[], o: MailDescribeOptions): Promise<MailDescribeDto> {
    const { snippets } = o as { readonly snippets?: unknown };
    if (typeof snippets !== 'boolean') throw internal();
    // Every id is checked before the first request.
    for (const id of ids) if (!isGmailId(id)) throw internal();
    return { items: await mapLimit(ids, KIT_LIMITS.linkedConcurrency, (id) => describeOne(id, snippets)) };
  }

  /** format=minimal: labels, the provider's size estimate, the received time (internalIso may throw, as today). */
  async function minimal(gid: string): Promise<{ labelIds: string[]; size: number | null; date: string | null }> {
    const m = await getJson('message', messagePath(gid, 'minimal'));
    return { labelIds: labelIdsOf(m), size: sizeEstimate(m.sizeEstimate), date: internalIso(m.internalDate) };
  }

  /** The raw message (format=raw) when it is at most fullParseMaxBytes; null when larger or answered too_large. */
  async function rawMessage(gid: string): Promise<Uint8Array | null> {
    let body: Record<string, unknown>;
    try {
      body = await getJson('message-raw', messagePath(gid, 'raw'));
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'too_large') return null;
      throw e;
    }
    const raw = decodeGmailB64(body.raw);
    if (raw === null) throw malformed();
    return raw.byteLength > KIT_LIMITS.fullParseMaxBytes ? null : raw;
  }

  /**
   * S2: the original of a reply or forward (mode 'original'): the raw form alone (route message-raw, GET
   * /gmail/v1/users/me/messages/{id}?format=raw), decoded and handed to the core only. Larger than
   * LIMITS.fullParseMaxBytes (or answered too_large) → too_large{limit}; gone → not_found{field}.
   */
  async function original(gid: string, field: 'replyToId' | 'forwardId'): Promise<MailFetchedDto> {
    let raw: Uint8Array | null;
    try {
      raw = await rawMessage(gid);
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'not_found') throw new BridgeError('not_found', { field });
      throw e;
    }
    if (raw === null) throw new BridgeError('too_large', { limit: KIT_LIMITS.fullParseMaxBytes });
    return { mode: 'original', bytes: raw, sizeBytes: raw.byteLength };
  }

  async function fetchMessage(id: LocalId, o: MailFetchOptions): Promise<MailFetchedDto> {
    const { mode, field } = o as { readonly mode?: unknown; readonly field?: unknown };
    if (mode === 'original') {
      if (!isGmailId(id) || (field !== 'replyToId' && field !== 'forwardId')) throw internal();
      return original(id, field);
    }
    if (mode !== 'get' && mode !== 'attachment') throw internal();
    if (!isGmailId(id)) throw internal();
    const gid: string = id;
    const meta = await minimal(gid);
    if (mode === 'attachment') {
      if (meta.size !== null && !isFullParse(meta.size)) throw new BridgeError('too_large', { limit: KIT_LIMITS.fullParseMaxBytes });
      const raw = await rawMessage(gid);
      if (raw === null) throw new BridgeError('too_large', { limit: KIT_LIMITS.fullParseMaxBytes });
      return { mode: 'attachment', bytes: raw, sizeBytes: raw.byteLength };
    }
    const summary = { containerName: locationOf(meta.labelIds), receivedAt: meta.date, flags: flagsOf(meta.labelIds) };
    const raw = meta.size === null || isFullParse(meta.size) ? await rawMessage(gid) : null;
    if (raw !== null) return { mode: 'linked', form: 'raw', bytes: raw, providerSize: meta.size, summary };
    // Large message: headers and one text part from format=full (a too_large here propagates, as today).
    const full = await getJson('message-raw', messagePath(gid, 'full'));
    const parts = walkParts(full.payload);
    const pick = parts.html !== null ? { kind: 'html' as const, p: parts.html } : parts.text !== null ? { kind: 'text' as const, p: parts.text } : null;
    return {
      mode: 'linked',
      form: 'rebuilt',
      rebuilt: {
        headers: keptRebuiltHeaders(headerList(full.payload)).map((x) => ({ name: x.name, value: x.value })),
        transportHeaders: true,
        structured: null,
        body: pick === null ? null : { kind: pick.kind, content: decodeCharset(pick.p.data, pick.p.charset) },
        // synthesizeAndParse turns a non-finite size into 0; JSON can only give Infinity (1e999), which the model refuses.
        attachments: parts.attachments.map((a) => ({
          filename: a.filename, mimeType: a.mimeType, sizeBytes: Number.isFinite(a.sizeBytes) ? a.sizeBytes : 0, inline: a.inline,
        })),
      },
      providerSize: meta.size,
      summary,
    };
  }

  // ---- S2 writes ----

  /**
   * The connector's layer of the write status mapping (the vault below maps first): the `status` event, then 409/412 →
   * conflict; a 5xx on drafts.create (`unknown`) → outcome_unknown; anything else as a read (linkedStatusError: 400
   * unsupported{gmail_rejected}, 401 upstream_auth_failed{linked_auth}, 403 upstream_auth_failed{linked_forbidden},
   * 404/410 not_found, 413 too_large, 429 rate_limited{gmail_throttled}, other upstream_unavailable{gmail_status}).
   */
  function writeFailure(route: string, res: HttpResponse, unknown: boolean): BridgeError {
    h.log.event('status', { route, status: res.status });
    const s = res.status;
    if (s === 409 || s === 412) return new BridgeError('conflict');
    if (unknown && s >= 500 && s <= 599) return new BridgeError('outcome_unknown');
    return linkedStatusError('gmail', s, res.headers['retry-after'] ?? null);
  }

  /** One modify (idempotent). Returns the labels the message has now, or null when the answer does not say. */
  async function modifyOne(gid: string, body: string): Promise<string[] | null> {
    const res = await h.http({ route: 'message-modify', method: 'POST', path: modifyPath(gid), body });
    if (!isOk(res)) throw writeFailure('message-modify', res, false);
    const m = parseGmailJson(res.body);
    return m === null || !Array.isArray(m.labelIds) ? null : labelIdsOf(m);
  }

  /** One message to Trash (idempotent; no body at all). */
  async function trashOne(gid: string): Promise<void> {
    const res = await h.http({ route: 'message-trash', method: 'POST', path: trashPath(gid) });
    if (!isOk(res)) throw writeFailure('message-trash', res, false);
  }

  async function update(ids: readonly LocalId[], change: MailChange, o?: MailUpdateOptions): Promise<MailUpdateOutcomeDto> {
    const { markRead, flagged } = change as { readonly markRead?: unknown; readonly flagged?: unknown };
    const dest = destinationLocal(change, o);
    const move: GmailMove = dest === null ? { add: [], remove: [], trash: false } : gmailMoveOf(dest);
    const add: string[] = [...move.add];
    const remove: string[] = [...move.remove];
    if (markRead === true) remove.push('UNREAD');
    else if (markRead === false) add.push('UNREAD');
    if (flagged === true) add.push('STARRED');
    else if (flagged === false) remove.push('STARRED');
    const body = add.length + remove.length === 0 ? null : modifyBody(add, remove);
    if (add.length + remove.length > 0 && body === null) throw internal();
    if (body === null && !move.trash) throw internal();
    // Every id is checked before the first request, so a malformed one never leaves the batch half done.
    for (const id of ids) if (!isGmailId(id)) throw internal();
    const results: MailUpdateResultDto[] = [];
    let firstFatal: MailUpdateOutcomeDto['firstFatal'] = null;
    let succeeded = false;
    // Once an id fails with anything but not_found, no further request is sent: every later id fails with that code.
    let stopped: string | null = null;
    for (const id of ids) {
      if (stopped !== null) {
        results.push({ local: id, ok: false, newLocal: null, error: stopped as MailUpdateResultDto['error'] });
        continue;
      }
      try {
        const now = body !== null ? await modifyOne(id, body) : null;
        if (move.trash) await trashOne(id);
        else if (dest !== null && now !== null && stillHeld(dest, now)) {
          // Nothing moved: only the flags of the change, if any, were applied.
          results.push({ local: id, ok: false, newLocal: null, error: 'unsupported' });
          continue;
        }
        // Gmail ids never change: the new local is the id itself.
        results.push({ local: id, ok: true, newLocal: id, error: null });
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

  async function saveDraft(m: ComposedMessage, o: MailAppendOptions): Promise<MailAppendedDto> {
    const { mode, bytes } = m as { readonly mode?: unknown; readonly bytes?: unknown };
    if (mode !== 'draft' || !(bytes instanceof Uint8Array)) throw internal();
    // A reply's thread, recorded by the category through threadRef (MailAppendOptions.threadRef); absent or null: none.
    const { threadRef: thread } = o as { readonly threadRef?: unknown };
    if (thread !== undefined && thread !== null && !isGmailId(thread)) throw internal();
    let res: HttpResponse;
    try {
      res = await h.http({ route: 'draft-create', method: 'POST', path: GMAIL_DRAFTS_PATH, body: draftBody(bytes, typeof thread === 'string' ? thread : null) });
    } catch (e) {
      if (isUnknownTransportFailure(e)) throw new BridgeError('outcome_unknown');
      throw e;
    }
    if (!isOk(res)) throw writeFailure('draft-create', res, true);
    const local = draftMessageIdOf(parseGmailJson(res.body));
    return { local: local === null ? null : asLocal(local) };
  }

  /** S2: a Gmail reply's thread: the original's threadId (format=minimal, route message-thread); null when it has none. */
  async function threadRef(id: LocalId): Promise<ThreadRefDto> {
    if (!isGmailId(id)) throw internal();
    const res = await h.http({ route: 'message-thread', method: 'GET', path: threadPath(id) });
    if (res.status === 404 || res.status === 410) {
      h.log.event('status', { route: 'message-thread', status: res.status });
      throw new BridgeError('not_found', { field: 'replyToId' });
    }
    if (!isOk(res)) throw statusFailure('message-thread', res);
    const body = parseGmailJson(res.body);
    if (body === null) throw malformed();
    return threadIdOf(body);
  }

  return Object.freeze({ listContainers, resolveContainer, search, fetchMessage, update, saveDraft, threadRef, describe });
}

/** The code half: the declaration's base capabilities (no probe, no request) and the per-call connector. */
export function gmailMailImpl(): ConnectorImpl<MailConnector, MailCapability, unknown> {
  return {
    capabilities: async (): Promise<readonly MailCapability[]> => gmailMail.baseCapabilities.slice(),
    create: (h: ConnectorHandles<unknown>): MailConnector => createGmailMail(h),
  };
}

/** The Gmail mail connector: its declaration (by identity) and this code. */
export const gmailMailConnector = defineConnector(gmailMail, gmailMailImpl());
