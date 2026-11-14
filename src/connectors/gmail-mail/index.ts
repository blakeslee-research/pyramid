// The Gmail mail connector (GATEWAY-CONTRACTS C§3, C§6.2; the mail connector interface of src/categories/mail/dto.ts):
// Gmail (Google Workspace) through the Gmail API v1, read-only, over its declaration ./manifest (one bearer endpoint,
// routes labels, label, messages-list, message, message-raw).
//
// WHAT IT IS. The provider work of the old linked Gmail service (src/linked/gmail.ts at commit 20dd784, frozen as
// test/oracle/linked-gmail-head.ts) MOVED here: the label list and its system-label filter, the per-label count reads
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
import type { ConnectorHandles, ConnectorImpl, HttpResponse, LocalId, MailCapability } from '../../gateway/contract';
import type {
  MailConnector, MailContainerDto, MailContainerListDto, MailContainerRef, MailEnvelopeDto, MailFetchedDto, MailFetchOptions,
  MailListOptions, MailPageRequest, MailQuery, MailSearchPageDto,
} from '../../categories/mail/dto';
import { mapLimit } from '../../protocols/mailrest/common';
import {
  ALL_MAIL, decodeGmailB64, flagsOf, GMAIL_LABELS_PATH, gmailSearchTerms, headerBlock, headerList, internalIso, internalIsoOrNull,
  isGmailId, isJsonObject, isListedSystem, isPageToken, keptRebuiltHeaders, labelCountsOf, labelIdsOf, labelPath, labelsOf,
  locationOf, messageIdsOf, messagePath, messagesListPath, metadataPath, nextPageTokenOf, parseGmailJson, roleLabelOf,
  roleOfLabel, sizeEstimate, stringOrNull, walkParts, type GmailLabel,
} from '../../protocols/mailrest/gmail';
import { decodeCharset, isFullParse } from '../../protocols/mime/parse';
import { gmailMail } from './manifest';

/** More labels than this (after the system-label filter) → too_large{too_many_folders} (today's literal). */
const LABELS_MAX = 1000;
/** A label's counts are read only while more than this is left before the deadline (today's literal). */
const COUNT_RESERVE_MS = 5_000;
/** All Mail's container local (today's cursor `f` for a search without a label). */
const ALL_MAIL_LOCAL = '*';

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

function isOk(res: HttpResponse): boolean {
  return res.status >= 200 && res.status < 300;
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

  /** One hit's envelope (block form) from its metadata answer, in the container it was searched in. */
  function envelopeOf(gid: string, m: Record<string, unknown>, c: MailContainerDto, withSnippet: boolean): MailEnvelopeDto {
    const payload = m.payload;
    const payloadType = isJsonObject(payload) ? (stringOrNull(payload.mimeType) ?? '').toLowerCase() : '';
    return {
      local: asLocal(gid),
      containers: [c.local],
      containerName: c.fullName,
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
    if (c === undefined) throw internal();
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
      return m === null ? null : envelopeOf(gid, m, c, withSnippet);
    });
    const next = nextPageTokenOf(body);
    return {
      items: envs.filter((e): e is MailEnvelopeDto => e !== null),
      next: next === null ? null : { f: c.local, t: next },
    };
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

  async function fetchMessage(id: LocalId, o: MailFetchOptions): Promise<MailFetchedDto> {
    const mode = (o as { readonly mode?: unknown }).mode;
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

  return Object.freeze({ listContainers, resolveContainer, search, fetchMessage });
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
