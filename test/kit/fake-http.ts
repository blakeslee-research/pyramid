// Test kit (GATEWAY-CONTRACTS C§15, amendment A-M17): the scripted HTTP worlds of the conformance kit, an in-memory
// Microsoft Graph mail API and an in-memory Gmail API. Test code.
//
//   const server = scriptedGraphServer(GRAPH_MAIL_SEED);
//   const f = fakeBearerHandles(graphMailConnector, { server });   // test/kit/fake-handles.ts (bearer mode)
//   server.statusAt('folders', 1, 503);                             // the first root listing answers 503
//   ... run the connector ...
//   server.requests();                                              // every request, classified by declared route
//
// WHERE IT STANDS. Exactly where the token vault's raw request (LinkedApi.request, src/gateway/oauth/access.ts) stands in
// production: under the REAL handles (src/gateway/handles.ts createConnectorHandles) and the REAL route checker compiled
// from the declaration, so it only ever receives a target the checker accepted, with the route's response limit and the
// handle's timeout. `server.transport` is that BearerTransport ({host, request}). Like the vault, `request` RETURNS the
// final response whatever its status (the vault's 401 refresh and transient retry are below the contract: a scripted
// status is the final one) and THROWS only what the vault and the egress throw, as BridgeErrors:
//  - a redirect (`redirectAt`): upstream_unavailable{redirect_rejected} (the egress never follows one);
//  - an answer over the request's maxBytes (`oversizedAt`, or a real body that large): too_large{graph_response |
//    gmail_response} (the egress caps every answer with the route's limit);
//  - an answer slower than the request's timeoutMs (`slowAt`): upstream_unavailable{timeout}.
// Every thrown value is kept (`raisedBelow()`) so a case can check the category received it by identity.
//
// THE PROVIDERS answer the requests the linked connectors' walks issue (path, query and JSON as the routes of
// src/connectors/{graph-mail,gmail-mail}/manifest.ts declare them, and as test/fakes/fake-linked.ts and the recorded
// golden show for today's services):
//  - Graph: /v1.0/me/mailFolders (route folders), …/<id>/childFolders (folder-children), …/<well-known name>
//    (well-known: {id, displayName}, 404 when no folder holds the role), …/<id> (folder-get), …/<urlPart>/messages
//    (messages-list: $top, $filter, $search, $orderby, $skiptoken / $skip), /v1.0/me/messages/<id> (message-meta: the
//    metadata form, or the full JSON form when $select names internetMessageHeaders), …/$value (message-raw), …/attachments.
//    Folder and message pages carry @odata.nextLink with `$skiptoken=off<offset>`.
//  - Gmail: /gmail/v1/users/me/labels (labels), …/labels/<id> (label: counts), …/messages (messages-list: maxResults,
//    labelIds, q, pageToken; nextPageToken `pg<offset>`), …/messages/<id>?format=minimal|metadata (message) and
//    format=raw|full (message-raw).
// S2 adds the WRITES the connectors' write routes send (the transport then also receives the request's `method`, `body` and
// `bodyType`, exactly as the vault's raw request does; a GET's call and its record are unchanged):
//  - Graph: POST /v1.0/me/messages (draft-create: the base64 MIME becomes a draft in the Drafts folder, 201 with the message),
//    POST …/messages/<id>/move (message-move: {"destinationId": a well-known name or a folder id}, 201 with the message under
//    the SAME id, or a NEW one after `moveIssuesNewIds()`; a well-known name the world has no folder for: 404),
//    PATCH …/messages/<id> (message-flags: isRead and the nested flag.flagStatus, 200 with the message);
//  - Gmail: POST …/messages/<id>/modify (message-modify: addLabelIds and removeLabelIds; SENT and DRAFT can never be applied),
//    POST …/messages/<id>/trash (message-trash: adds TRASH, removes INBOX; the body must be empty),
//    POST …/drafts (draft-create: {"message":{"raw","threadId"?}}, a message with the DRAFT label, {id, message:{id}}).
// The effects are real: the next listing, count or read sees them (`messageState`, `createdDrafts`). `dropRole(role)` takes
// the folder or label holding a role out of the world (a Graph mailbox without the Archive folder). A write record carries
// `method`, `body` (UTF-8 text) and `bodyType` besides today's four fields.
// Anything else answers 404 with a JSON error body. Every error body carries HTTP_ERROR_BODY_CANARY.
//
// Answers resolve on a later macrotask (one setTimeout(0) each), so requests overlap and `maxInFlight()` shows the
// concurrency the handles allowed.
import type { LinkedHttpResponse } from '../../src/core/egress';
import { BridgeError } from '../../src/core/errors';
import type { BearerTransport } from '../../src/gateway/handles';
import {
  coreAddress, coreBody, coreHeaderFields, coreMessageSize, gmailLabelIdsOf, HTTP_ERROR_BODY_CANARY, type MailCoreMessageSeed,
  type MailCoreRole, type MailHttpRequestRecord, type MailNextLinkForm, type MailWorldSeedCore,
} from '../../src/categories/mail/conformance';

export type HttpProviderKind = 'graph' | 'gmail';
type Occurrence = number | 'every';
type Fault =
  | { readonly kind: 'status'; readonly status: number; readonly retryAfter: string | undefined }
  | { readonly kind: 'malformed' }
  | { readonly kind: 'oversized' }
  | { readonly kind: 'slow'; readonly ms: number }
  | { readonly kind: 'redirect'; readonly location: string };
interface Rule { readonly route: string; readonly occurrence: Occurrence; readonly fault: Fault }

/** What the transport receives besides the path (the vault's raw request options): a GET carries the first two only. */
export interface HttpRequestOptions {
  readonly maxBytes: number; readonly timeoutMs: number;
  readonly method?: 'POST' | 'PATCH'; readonly body?: Uint8Array; readonly bodyType?: string;
}

/** The hosts the two providers answer on (the declarations' fixed bearer hosts). */
export const HTTP_HOSTS: Readonly<Record<HttpProviderKind, string>> = Object.freeze({ graph: 'graph.microsoft.com', gmail: 'gmail.googleapis.com' });
/** The access token the scripted vault attaches (a canary: it must never reach a result, a log line or an error). */
export const HTTP_TOKEN_CANARY = 'zqTOKENcanary7B';
/** 4 MiB, the full-parse threshold. */
const FULL_PARSE_MAX = 4 * 1024 * 1024;

const GRAPH_WELL_KNOWN: Readonly<Record<string, MailCoreRole>> = Object.freeze({
  inbox: 'inbox', sentitems: 'sent', drafts: 'drafts', deleteditems: 'trash', junkemail: 'junk', archive: 'archive',
});

/** Hooks the bearer mode of fakeHandles sets: the fake clock. */
export interface HttpServerHooks {
  now(): number;
  advance(ms: number): void;
}

function b64url(bytes: Uint8Array, padded: boolean): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  const s = btoa(bin).replace(/\+/g, '-').replace(/\//g, '_');
  return padded ? s : s.replace(/=+$/, '');
}
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
const later = (): Promise<void> => new Promise((r) => setTimeout(r, 0));

/**
 * One scripted provider over a neutral seed (MailWorldSeedCore). Mutable: the switches below change how it answers, and
 * `addMessage` adds to the world. One server serves one call (the conformance runner builds a fresh one per handles).
 */
export class ScriptedHttpServer {
  readonly host: string;
  /** Set by the bearer mode of fakeHandles (default: a clock of its own that starts at 0). */
  hooks: HttpServerHooks;
  private readonly containers: MailWorldSeedCore['containers'][number][];
  private readonly messages: MailCoreMessageSeed[];
  private readonly seedCanaries: readonly string[];
  private readonly reqs: MailHttpRequestRecord[] = [];
  private readonly counts = new Map<string, number>();
  private readonly rules: Rule[] = [];
  private readonly extraHeaders: { readonly route: string; readonly name: string; readonly value: string }[] = [];
  private readonly pageSizes = new Map<string, number>();
  private link: MailNextLinkForm = 'canonical';
  private rawForm: 'unpadded' | 'padded' | 'malformed' = 'unpadded';
  private readonly raised: unknown[] = [];
  private inFlight = 0;
  private maxIn = 0;
  /** Gmail: the label ids of a message once a write changed them (else gmailLabelIdsOf(seed message)). */
  private readonly labelSets = new Map<string, string[]>();
  /** The drafts the world created from a draft-create request, in order. */
  private readonly drafted: { id: string; raw: string; threadId: string | null }[] = [];
  private newIds = false;
  private seqId = 0;
  /** The transport the handles are given (the vault's raw request contract). */
  readonly transport: BearerTransport;

  constructor(readonly provider: HttpProviderKind, seed: MailWorldSeedCore) {
    this.host = HTTP_HOSTS[provider];
    this.containers = seed.containers.map((c) => ({ ...c }));
    this.messages = seed.messages.map((m) => ({ ...m }));
    this.seedCanaries = [...seed.canaries];
    let t = 0;
    this.hooks = { now: () => t, advance: (ms) => { t += ms; } };
    this.transport = Object.freeze({ host: this.host, request: (path: string, o: HttpRequestOptions) => this.request(path, o) });
  }

  // ---- switches ----
  /** The `occurrence`-th (1-based) request of `route`, or every one, answers `status` (with that Retry-After). */
  statusAt(route: string, occurrence: Occurrence, status: number, retryAfter?: string): void {
    this.rules.push({ route, occurrence, fault: { kind: 'status', status, retryAfter } });
  }
  /** … answers 200 with a body that is not JSON. */
  malformedAt(route: string, occurrence: Occurrence): void {
    this.rules.push({ route, occurrence, fault: { kind: 'malformed' } });
  }
  /** … is refused by the egress as larger than the route's limit. */
  oversizedAt(route: string, occurrence: Occurrence): void {
    this.rules.push({ route, occurrence, fault: { kind: 'oversized' } });
  }
  /** … answers after the clock advanced by `ms` (more than the request's timeout: upstream_unavailable{timeout}). */
  slowAt(route: string, occurrence: number, ms: number): void {
    this.rules.push({ route, occurrence, fault: { kind: 'slow', ms } });
  }
  /** … answers a redirect to `location` (refused by the egress; never followed). */
  redirectAt(route: string, occurrence: number, location: string): void {
    this.rules.push({ route, occurrence, fault: { kind: 'redirect', location } });
  }
  /** Every answer of `route` ('*': every route) carries this response header. */
  headerAt(route: string, name: string, value: string): void {
    this.extraHeaders.push({ route, name, value });
  }
  /** At most `n` entries per page on `route`. */
  pageSize(route: string, n: number): void {
    this.pageSizes.set(route, n);
  }
  /** The form of next links (Graph folder listings) and page tokens (Gmail message lists) handed out. */
  nextLink(form: MailNextLinkForm): void {
    this.link = form;
  }
  /** Gmail's raw form encoding. */
  rawEncoding(form: 'unpadded' | 'padded' | 'malformed'): void {
    this.rawForm = form;
  }
  /** Adds a message to the world. */
  addMessage(m: MailCoreMessageSeed): void {
    this.messages.push({ ...m });
  }
  /** A Graph move answers 201 under a NEW id (what Graph does without immutable ids) instead of the same one. */
  moveIssuesNewIds(): void {
    this.newIds = true;
  }
  /** Takes the container holding `role` (and its messages' membership) out of the world: the folder or label is gone. */
  dropRole(role: MailCoreRole): void {
    const i = this.containers.findIndex((c) => c.role === role);
    if (i >= 0) this.containers.splice(i, 1);
  }
  /** The state of a message now (null when the world has none): its container, label ids, read, flagged and draft state. */
  messageState(id: string): { readonly id: string; readonly container: string; readonly labels: readonly string[]; readonly seen: boolean; readonly flagged: boolean; readonly draft: boolean } | null {
    const m = this.messages.find((x) => x.id === id);
    if (m === undefined) return null;
    return { id: m.id, container: m.container, labels: this.provider === 'gmail' ? this.gl(m) : [m.container], seen: m.seen, flagged: m.flagged, draft: m.draft };
  }
  /** Every draft the world created from a draft-create request: its id, its MIME text and its thread (Gmail), in order. */
  createdDrafts(): readonly { readonly id: string; readonly raw: string; readonly threadId: string | null }[] {
    return this.drafted.map((d) => ({ ...d }));
  }
  /** The label ids Gmail reports for `m` now. */
  private gl(m: MailCoreMessageSeed): string[] {
    return this.labelSets.get(m.id) ?? gmailLabelIdsOf(m);
  }

  // ---- inspection ----
  requests(): readonly MailHttpRequestRecord[] {
    return [...this.reqs];
  }
  raisedBelow(): readonly unknown[] {
    return [...this.raised];
  }
  maxInFlight(): number {
    return this.maxIn;
  }
  canaries(): readonly string[] {
    return [...this.seedCanaries, HTTP_TOKEN_CANARY];
  }
  token(): string {
    return HTTP_TOKEN_CANARY;
  }
  /** The messages of the role-inbox container. */
  inboxCount(): number {
    const inbox = this.containers.find((c) => c.role === 'inbox');
    return inbox === undefined ? 0 : this.messages.filter((m) => m.container === inbox.id).length;
  }
  inboxId(): string | null {
    return this.containers.find((c) => c.role === 'inbox')?.id ?? null;
  }

  async request(path: string, o: HttpRequestOptions): Promise<LinkedHttpResponse> {
    const [pathname, query] = splitTarget(path);
    const route = this.classify(pathname, query, o.method ?? 'GET');
    const key = route ?? '?';
    const n = (this.counts.get(key) ?? 0) + 1;
    this.counts.set(key, n);
    this.reqs.push(Object.freeze({
      route, path, maxBytes: o.maxBytes, timeoutMs: o.timeoutMs,
      ...(o.method !== undefined ? { method: o.method, body: new TextDecoder().decode(o.body ?? new Uint8Array(0)), ...(o.bodyType !== undefined ? { bodyType: o.bodyType } : {}) } : {}),
    }));
    this.inFlight++;
    this.maxIn = Math.max(this.maxIn, this.inFlight);
    try {
      await later();
      const fault = route === null ? undefined : this.rules.find((r) => r.route === route && (r.occurrence === 'every' || r.occurrence === n))?.fault;
      if (fault?.kind === 'slow') {
        this.hooks.advance(fault.ms);
        if (fault.ms > o.timeoutMs) throw this.raise(new BridgeError('upstream_unavailable', { reason: 'timeout' }));
      }
      if (fault?.kind === 'redirect') {
        // The egress (redirect: 'manual') refuses any 3xx; the location is never requested.
        throw this.raise(new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' }));
      }
      if (fault?.kind === 'oversized') throw this.raise(this.tooLarge());
      let res: { status: number; body: Uint8Array; type: string; retryAfter?: string };
      if (fault?.kind === 'status') {
        res = { ...this.errorBody(fault.status), ...(fault.retryAfter !== undefined ? { retryAfter: fault.retryAfter } : {}) };
      } else if (fault?.kind === 'malformed') {
        res = { status: 200, body: utf8('{"value": [ {"id": '), type: 'application/json' };
      } else {
        res = route === null ? this.errorBody(404) : this.answer(route, pathname, new URLSearchParams(query), o);
      }
      if (res.body.byteLength > o.maxBytes) throw this.raise(this.tooLarge());
      const headers = new Headers({ 'content-type': res.type, 'request-id': `req-${this.reqs.length}` });
      if (res.retryAfter !== undefined) headers.set('retry-after', res.retryAfter);
      for (const h of this.extraHeaders) if (h.route === '*' || h.route === route) headers.append(h.name, h.value);
      return { status: res.status, headers, bytes: res.body };
    } finally {
      this.inFlight--;
    }
  }

  private raise(e: BridgeError): BridgeError {
    this.raised.push(e);
    return e;
  }
  private tooLarge(): BridgeError {
    return new BridgeError('too_large', { reason: `${this.provider}_response` });
  }
  private errorBody(status: number): { status: number; body: Uint8Array; type: string } {
    return { status, body: utf8(JSON.stringify({ error: { code: 'ErrorSimulated', message: `Simulated ${status}: ${HTTP_ERROR_BODY_CANARY}` } })), type: 'application/json' };
  }
  private json(v: unknown): { status: number; body: Uint8Array; type: string } {
    return { status: 200, body: utf8(JSON.stringify(v)), type: 'application/json' };
  }

  /** The declared route a received target belongs to (the server's own reading of the path), or null. */
  classify(pathname: string, query: string, method: string = 'GET'): string | null {
    if (method !== 'GET') return this.classifyWrite(pathname, method);
    if (this.provider === 'graph') {
      if (pathname === '/v1.0/me/mailFolders') return 'folders';
      if (/^\/v1\.0\/me\/mailFolders\/[^/]+\/childFolders$/.test(pathname)) return 'folder-children';
      if (/^\/v1\.0\/me\/mailFolders\/[^/]+\/messages$/.test(pathname)) return 'messages-list';
      const one = /^\/v1\.0\/me\/mailFolders\/([^/]+)$/.exec(pathname);
      if (one !== null) return Object.prototype.hasOwnProperty.call(GRAPH_WELL_KNOWN, one[1] ?? '') ? 'well-known' : 'folder-get';
      if (/^\/v1\.0\/me\/messages\/[^/]+\/\$value$/.test(pathname)) return 'message-raw';
      if (/^\/v1\.0\/me\/messages\/[^/]+\/attachments$/.test(pathname)) return 'attachments';
      if (/^\/v1\.0\/me\/messages\/[^/]+$/.test(pathname)) return 'message-meta';
      return null;
    }
    if (pathname === '/gmail/v1/users/me/labels') return 'labels';
    if (/^\/gmail\/v1\/users\/me\/labels\/[^/]+$/.test(pathname)) return 'label';
    if (pathname === '/gmail/v1/users/me/messages') return 'messages-list';
    if (/^\/gmail\/v1\/users\/me\/messages\/[^/]+$/.test(pathname)) {
      const format = new URLSearchParams(query).get('format');
      return format === 'raw' || format === 'full' ? 'message-raw' : 'message';
    }
    return null;
  }

  private answer(route: string, pathname: string, q: URLSearchParams, o: HttpRequestOptions): { status: number; body: Uint8Array; type: string } {
    if (o.method !== undefined) return this.provider === 'graph' ? this.graphWrite(route, pathname, o) : this.gmailWrite(route, pathname, o);
    return this.provider === 'graph' ? this.graph(route, pathname, q) : this.gmail(route, pathname, q);
  }

  // ---- the writes (S2) ----
  private classifyWrite(pathname: string, method: string): string | null {
    if (this.provider === 'graph') {
      if (method === 'POST' && pathname === '/v1.0/me/messages') return 'draft-create';
      if (method === 'POST' && /^\/v1\.0\/me\/messages\/[^/]+\/move$/.test(pathname)) return 'message-move';
      if (method === 'PATCH' && /^\/v1\.0\/me\/messages\/[^/]+$/.test(pathname)) return 'message-flags';
      return null;
    }
    if (method !== 'POST') return null;
    if (pathname === '/gmail/v1/users/me/drafts') return 'draft-create';
    if (/^\/gmail\/v1\/users\/me\/messages\/[^/]+\/modify$/.test(pathname)) return 'message-modify';
    if (/^\/gmail\/v1\/users\/me\/messages\/[^/]+\/trash$/.test(pathname)) return 'message-trash';
    return null;
  }
  private created_(status: number, v: unknown): { status: number; body: Uint8Array; type: string } {
    return { status, body: utf8(JSON.stringify(v)), type: 'application/json' };
  }
  private jsonBody(o: HttpRequestOptions): Record<string, unknown> | null {
    try {
      const v: unknown = JSON.parse(new TextDecoder().decode(o.body ?? new Uint8Array(0)));
      return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
    } catch {
      return null;
    }
  }
  private graphWrite(route: string, pathname: string, o: HttpRequestOptions): { status: number; body: Uint8Array; type: string } {
    if (route === 'draft-create') {
      let raw: string;
      try {
        raw = new TextDecoder().decode(Uint8Array.from(atob(new TextDecoder().decode(o.body ?? new Uint8Array(0))), (ch) => ch.charCodeAt(0)));
      } catch {
        return this.errorBody(400);
      }
      const drafts = this.containers.find((c) => c.role === 'drafts');
      if (drafts === undefined) return this.errorBody(404);
      const id = `AAMkNewDraft${String(++this.seqId).padStart(4, '0')}`;
      const m: MailCoreMessageSeed = {
        id, container: drafts.id, raw, seen: true, flagged: false, draft: true, receivedAt: '2026-11-11T12:00:00Z', size: null, snippet: '', attachments: [],
      };
      this.messages.push(m);
      this.drafted.push({ id, raw, threadId: null });
      return this.created_(201, this.graphMessage(m));
    }
    const m = this.messages.find((x) => x.id === this.segment(pathname, 4));
    if (m === undefined) return this.errorBody(404);
    const body = this.jsonBody(o);
    if (body === null) return this.errorBody(400);
    if (route === 'message-move') {
      const dest = body.destinationId;
      if (typeof dest !== 'string') return this.errorBody(400);
      const role = GRAPH_WELL_KNOWN[dest];
      const target = role !== undefined ? this.containers.find((c) => c.role === role) : this.containers.find((c) => c.id === dest);
      if (target === undefined) return this.errorBody(404);
      const moved = m as { container: string; id: string };
      moved.container = target.id;
      if (this.newIds) moved.id = `${m.id}-m${++this.seqId}`;
      return this.created_(201, this.graphMessage(m));
    }
    // message-flags
    const w = m as { seen: boolean; flagged: boolean };
    if (typeof body.isRead === 'boolean') w.seen = body.isRead;
    const flag = body.flag;
    if (flag !== null && typeof flag === 'object') w.flagged = (flag as { flagStatus?: unknown }).flagStatus === 'flagged';
    return this.created_(200, this.graphMessage(m));
  }
  private gmailWrite(route: string, pathname: string, o: HttpRequestOptions): { status: number; body: Uint8Array; type: string } {
    if (route === 'draft-create') {
      const body = this.jsonBody(o);
      const message = body !== null && typeof body.message === 'object' && body.message !== null ? (body.message as Record<string, unknown>) : null;
      const rawText = message !== null && typeof message.raw === 'string' ? message.raw : null;
      if (rawText === null || !/^[A-Za-z0-9_-]*={0,2}$/.test(rawText)) return this.errorBody(400);
      const std = rawText.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
      let raw: string;
      try {
        raw = new TextDecoder().decode(Uint8Array.from(atob(std + '='.repeat((4 - (std.length % 4)) % 4)), (ch) => ch.charCodeAt(0)));
      } catch {
        return this.errorBody(400);
      }
      const threadId = typeof message?.threadId === 'string' ? message.threadId : null;
      const id = `18c2f0a1b2c3d5${String(++this.seqId).padStart(2, '0')}`;
      this.messages.push({
        id, container: 'DRAFT', raw, seen: true, flagged: false, draft: true, receivedAt: '2026-11-11T12:00:00Z', size: null, snippet: '', attachments: [],
      });
      this.labelSets.set(id, ['DRAFT']);
      this.drafted.push({ id, raw, threadId });
      return this.created_(200, { id: `r${this.seqId}`, message: { id, threadId: threadId ?? id, labelIds: ['DRAFT'] } });
    }
    const m = this.messages.find((x) => x.id === this.segment(pathname, 6));
    if (m === undefined) return this.errorBody(404);
    const labels = [...this.gl(m)];
    if (route === 'message-trash') {
      if ((o.body ?? new Uint8Array(0)).byteLength > 0) return this.errorBody(400);
      if (!labels.includes('TRASH')) labels.push('TRASH');
    } else {
      const body = this.jsonBody(o);
      const list = (k: string): string[] | null => {
        const v = body?.[k];
        return v === undefined ? [] : Array.isArray(v) && v.every((x) => typeof x === 'string') ? (v as string[]) : null;
      };
      const add = list('addLabelIds');
      const remove = list('removeLabelIds');
      if (body === null || add === null || remove === null) return this.errorBody(400);
      for (const l of [...add, ...remove]) if (l !== 'UNREAD' && !this.containers.some((c) => c.id === l)) return this.errorBody(400);
      if (add.some((l) => l === 'SENT' || l === 'DRAFT')) return this.errorBody(400);
      for (const l of add) if (!labels.includes(l)) labels.push(l);
      for (const l of remove) if (labels.includes(l)) labels.splice(labels.indexOf(l), 1);
    }
    if (route === 'message-trash') {
      const i = labels.indexOf('INBOX');
      if (i >= 0) labels.splice(i, 1);
    }
    this.labelSets.set(m.id, labels);
    const w = m as { seen: boolean; flagged: boolean };
    w.seen = !labels.includes('UNREAD');
    w.flagged = labels.includes('STARRED');
    return this.created_(200, { id: m.id, threadId: m.id, labelIds: labels });
  }

  // ---- Graph ----
  private segment(pathname: string, i: number): string {
    return decodeURIComponent(pathname.split('/')[i] ?? '');
  }
  private folderJson(c: MailWorldSeedCore['containers'][number]): Record<string, unknown> {
    const ms = this.messages.filter((m) => m.container === c.id);
    return {
      id: c.id, displayName: c.name, parentFolderId: c.parent ?? 'root', childFolderCount: this.containers.filter((x) => x.parent === c.id).length,
      totalItemCount: ms.length, unreadItemCount: ms.filter((m) => !m.seen).length,
    };
  }
  /** A page of `items` from the request's $skiptoken / $skip, with its next link; null for a token it never handed out. */
  private page<T>(route: string, items: readonly T[], q: URLSearchParams, top: number): { items: T[]; next: number | null } | null {
    const token = q.get('$skiptoken');
    const skip = q.get('$skip');
    let offset = 0;
    if (token !== null) {
      const m = /^off(\d{1,6})$/.exec(token);
      if (m === null) return null;
      offset = Number(m[1]);
    } else if (skip !== null) {
      offset = Number(skip);
    }
    const size = Math.min(top, this.pageSizes.get(route) ?? top);
    const end = offset + size;
    return { items: items.slice(offset, end), next: end < items.length ? end : null };
  }
  /** The next link of a folder listing, in the configured form (message lists always get the canonical one). */
  private graphLink(base: string, next: number, folderRoute: boolean): string {
    const canonical = `https://graph.microsoft.com${base}?%24select=id%2CdisplayName%2CtotalItemCount%2CunreadItemCount%2CchildFolderCount&%24top=100&%24skiptoken=off${next}`;
    if (!folderRoute) return `https://graph.microsoft.com${base}?%24top=100&%24skiptoken=off${next}`;
    switch (this.link) {
      case 'canonical': return canonical;
      case 'other-path': return `https://graph.microsoft.com/v1.0/users/victim/mailFolders?%24skiptoken=off${next}`;
      case 'absolute': return `https://graph.microsoft.com${base}?%24skiptoken=off${next}&%24deltaLink=https%3A%2F%2Fevil.example%2Fsteal`;
      case 'other-host': return `https://evil.example${base}?%24skiptoken=off${next}`;
      case 'http': return `http://graph.microsoft.com${base}?%24skiptoken=off${next}`;
      case 'unparsable': return `not a link off${next}`;
      case 'no-token': return `https://graph.microsoft.com${base}?%24top=100`;
    }
  }
  private graphMessage(m: MailCoreMessageSeed): Record<string, unknown> {
    const h = coreHeaderFields(m.raw);
    const get = (n: string): string | null => h.find((x) => x.name.toLowerCase() === n)?.value ?? null;
    const addr = (v: string | null): unknown => (v === null ? null : { emailAddress: coreAddress(v) });
    const list = (v: string | null): unknown[] => (v === null ? [] : v.split(',').map((s) => ({ emailAddress: coreAddress(s) })));
    return {
      id: m.id, receivedDateTime: m.receivedAt, from: addr(get('from')), toRecipients: list(get('to')), ccRecipients: list(get('cc')),
      subject: get('subject'), bodyPreview: m.snippet, isRead: m.seen, isDraft: m.draft, flag: { flagStatus: m.flagged ? 'flagged' : 'notFlagged' },
      hasAttachments: m.attachments.length > 0, parentFolderId: m.container,
      singleValueExtendedProperties: [{ id: 'Integer 0xe08', value: String(coreMessageSize(m)) }],
    };
  }
  private graph(route: string, pathname: string, q: URLSearchParams): { status: number; body: Uint8Array; type: string } {
    const top = Number(q.get('$top') ?? '100') || 100;
    if (route === 'folders' || route === 'folder-children') {
      const parent = route === 'folders' ? null : this.segment(pathname, 4);
      if (parent !== null && !this.containers.some((c) => c.id === parent)) return this.errorBody(404);
      const p = this.page(route, this.containers.filter((c) => c.parent === parent), q, top);
      if (p === null) return this.errorBody(400);
      const base = parent === null ? '/v1.0/me/mailFolders' : `/v1.0/me/mailFolders/${encodeURIComponent(parent)}/childFolders`;
      return this.json({ value: p.items.map((c) => this.folderJson(c)), ...(p.next !== null ? { '@odata.nextLink': this.graphLink(base, p.next, true) } : {}) });
    }
    if (route === 'well-known') {
      const c = this.containers.find((x) => x.role === GRAPH_WELL_KNOWN[this.segment(pathname, 4)]);
      return c === undefined ? this.errorBody(404) : this.json({ id: c.id, displayName: c.name });
    }
    if (route === 'folder-get') {
      const c = this.containers.find((x) => x.id === this.segment(pathname, 4));
      return c === undefined ? this.errorBody(404) : this.json({ id: c.id, displayName: c.name });
    }
    if (route === 'messages-list') {
      const part = this.segment(pathname, 4);
      const role = GRAPH_WELL_KNOWN[part];
      const c = role !== undefined ? this.containers.find((x) => x.role === role) : this.containers.find((x) => x.id === part);
      if (c === undefined) return this.errorBody(404);
      const filter = q.get('$filter') ?? '';
      const words = (q.get('$search') ?? '').replace(/"/g, '').split(' ').filter((w) => w.length > 0).map((w) => w.replace(/^(from|to|subject):/, '').toLowerCase());
      const ms = this.messages.filter((m) => m.container === c.id)
        .filter((m) => !filter.includes('isRead eq false') || !m.seen)
        .filter((m) => !filter.includes("flag/flagStatus eq 'flagged'") || m.flagged)
        .filter((m) => words.every((w) => m.raw.toLowerCase().includes(w)))
        .sort((a, b) => Date.parse(b.receivedAt) - Date.parse(a.receivedAt));
      const p = this.page(route, ms, q, top);
      if (p === null) return this.errorBody(400);
      const base = pathname;
      return this.json({ value: p.items.map((m) => this.graphMessage(m)), ...(p.next !== null ? { '@odata.nextLink': this.graphLink(base, p.next, false) } : {}) });
    }
    const m = this.messages.find((x) => x.id === this.segment(pathname, 4));
    if (m === undefined) return this.errorBody(404);
    if (route === 'message-raw') return { status: 200, body: utf8(m.raw), type: 'message/rfc822' };
    if (route === 'attachments') {
      return this.json({ value: m.attachments.map((a) => ({ name: a.name, contentType: a.contentType, size: a.size, isInline: a.inline })) });
    }
    const select = q.get('$select') ?? '';
    const g = this.graphMessage(m);
    if (select.includes('internetMessageHeaders')) {
      return this.json({
        internetMessageHeaders: coreHeaderFields(m.raw), subject: g.subject, from: g.from, toRecipients: g.toRecipients, ccRecipients: g.ccRecipients,
        bccRecipients: [], replyTo: [], internetMessageId: coreHeaderFields(m.raw).find((x) => x.name.toLowerCase() === 'message-id')?.value ?? null,
        receivedDateTime: m.receivedAt, body: { contentType: 'text', content: coreBody(m.raw) },
      });
    }
    // A read that selects the message list's fields (describe) gets the listing's message object.
    if (select.includes('bodyPreview')) return this.json(g);
    return this.json({
      id: m.id, parentFolderId: m.container, receivedDateTime: m.receivedAt, isRead: m.seen, isDraft: m.draft, flag: g.flag,
      singleValueExtendedProperties: g.singleValueExtendedProperties,
    });
  }

  // ---- Gmail ----
  private gmailToken(next: number): string | null {
    switch (this.link) {
      case 'canonical': return `pg${next}`;
      case 'other-path': return '../users/victim/messages';
      case 'absolute': return 'https://gmail.googleapis.com/gmail/v1/users/victim/messages?pageToken=pg3';
      case 'other-host': return 'https://evil.example/next';
      case 'http': return 'http://evil.example/next';
      case 'unparsable': return 'pg 3 !';
      case 'no-token': return null;
    }
  }
  private gmail(route: string, pathname: string, q: URLSearchParams): { status: number; body: Uint8Array; type: string } {
    if (route === 'labels') return this.json({ labels: this.containers.map((c) => ({ id: c.id, name: c.name, type: c.system ? 'system' : 'user' })) });
    if (route === 'label') {
      const c = this.containers.find((x) => x.id === this.segment(pathname, 6));
      if (c === undefined) return this.errorBody(404);
      const ms = this.messages.filter((m) => this.gl(m).includes(c.id));
      return this.json({ id: c.id, name: c.name, type: c.system ? 'system' : 'user', messagesTotal: ms.length, messagesUnread: ms.filter((m) => this.gl(m).includes('UNREAD')).length });
    }
    if (route === 'messages-list') {
      const label = q.get('labelIds');
      const terms = q.get('q') ?? '';
      const words: string[] = [];
      for (const t of terms.match(/(?:[a-z]+:)?"[^"]*"|\S+/g) ?? []) {
        if (t === 'is:unread' || t === 'is:starred' || /^(after|before):/.test(t)) continue;
        const v = t.replace(/^(from|to|subject):/, '').replace(/"/g, '').trim().toLowerCase();
        if (v.length > 0) words.push(v);
      }
      const ms = this.messages
        .filter((m) => label === null || this.gl(m).includes(label))
        .filter((m) => !terms.includes('is:unread') || !m.seen)
        .filter((m) => !terms.includes('is:starred') || m.flagged)
        .filter((m) => words.every((w) => m.raw.toLowerCase().includes(w)))
        .sort((a, b) => Date.parse(b.receivedAt) - Date.parse(a.receivedAt));
      const token = q.get('pageToken');
      let offset = 0;
      if (token !== null) {
        const m = /^pg(\d{1,6})$/.exec(token);
        if (m === null) return this.errorBody(400);
        offset = Number(m[1]);
      }
      const max = Number(q.get('maxResults') ?? '100') || 100;
      const size = Math.min(max, this.pageSizes.get(route) ?? max);
      const end = offset + size;
      const next = end < ms.length ? this.gmailToken(end) : null;
      return this.json({
        messages: ms.slice(offset, end).map((m) => ({ id: m.id, threadId: m.id })), ...(next !== null ? { nextPageToken: next } : {}), resultSizeEstimate: ms.length,
      });
    }
    const m = this.messages.find((x) => x.id === this.segment(pathname, 6));
    if (m === undefined) return this.errorBody(404);
    const format = q.get('format');
    const labelIds = this.gl(m);
    const common = { id: m.id, threadId: m.id, labelIds, sizeEstimate: coreMessageSize(m), internalDate: String(Date.parse(m.receivedAt)) };
    const headers = coreHeaderFields(m.raw);
    const mimeType = (headers.find((h) => h.name.toLowerCase() === 'content-type')?.value ?? 'text/plain').split(';')[0]?.trim().toLowerCase() ?? 'text/plain';
    if (format === 'raw') {
      const raw = this.rawForm === 'malformed' ? '!!not*base64url!!' : b64url(utf8(m.raw), this.rawForm === 'padded');
      return this.json({ id: m.id, threadId: m.id, raw });
    }
    if (format === 'full') {
      const body = utf8(coreBody(m.raw));
      return this.json({ ...common, payload: { mimeType, filename: '', headers, body: { size: body.byteLength, data: b64url(body, false) }, parts: [] } });
    }
    if (format === 'metadata') {
      const wanted = q.getAll('metadataHeaders').map((x) => x.toLowerCase());
      return this.json({ ...common, snippet: m.snippet, payload: { mimeType, headers: headers.filter((h) => wanted.includes(h.name.toLowerCase())) } });
    }
    return this.json(common);
  }

  /** Adds a message the provider reports above 4 MiB to the inbox (a header outside the rebuild keep-set, one listed
   *  attachment); returns its id. */
  plantLargeMessage(): string {
    const inbox = this.inboxId();
    if (inbox === null) throw new Error('ScriptedHttpServer: the world has no inbox');
    const id = this.provider === 'graph' ? 'AAMkLarge0001' : '18c2f0a1b2c3d4ff';
    const raw = 'From: Boss <boss@example.org>\r\nTo: owner@work.example\r\nSubject: Big deck\r\nDate: Tue, 10 Nov 2026 09:30:00 +0000\r\n'
      + 'Message-ID: <big@example.org>\r\nX-Note: outside the keep-set\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nDeck attached.\r\n';
    this.addMessage({
      id, container: inbox, raw, seen: false, flagged: false, draft: false, receivedAt: '2026-11-10T09:30:00Z', size: FULL_PARSE_MAX + 1, snippet: 'Deck',
      attachments: [{ name: 'deck.pptx', contentType: 'application/vnd.ms-powerpoint', size: FULL_PARSE_MAX + 1, inline: false }],
    });
    return id;
  }
}

function splitTarget(path: string): [string, string] {
  const i = path.indexOf('?');
  return i < 0 ? [path, ''] : [path.slice(0, i), path.slice(i + 1)];
}

/** An in-memory Microsoft Graph mail API over `seed` (folders: `parent` the parent folder's id). */
export function scriptedGraphServer(seed: MailWorldSeedCore): ScriptedHttpServer {
  return new ScriptedHttpServer('graph', seed);
}
/** An in-memory Gmail API over `seed` (labels; `system` marks a system label). */
export function scriptedGmailServer(seed: MailWorldSeedCore): ScriptedHttpServer {
  return new ScriptedHttpServer('gmail', seed);
}
