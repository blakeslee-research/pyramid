// A scripted Gmail API (v1) mailbox server for the end-to-end tests (S2): gmail.googleapis.com as the Worker's egress
// reaches it. Test code; every value is a fixture.
//
// STATEFUL. One mailbox per signed-in identity (`mailbox(identityKey)`), found from the access token the request carries
// (token-server.ts issued it and knows its scopes). Labels (system labels, a user label with a '/' in its name), messages
// with label ids, threads, a HISTORY of label changes, drafts. What changes is real state:
//   - GET  /gmail/v1/users/me/profile                  emailAddress, messagesTotal, threadsTotal, historyId
//   - GET  …/labels, …/labels/{id}                     the label list; one label with its counts
//   - GET  …/messages?maxResults&labelIds&q&pageToken  ids and thread ids, newest first, nextPageToken `FAKEpg<offset>`
//   - GET  …/messages/{id}?format=minimal|metadata|raw|full   as the connector asks (metadata honours metadataHeaders; raw is
//                                                      unpadded base64url; full has a payload with headers and a body part)
//   - GET  …/history?startHistoryId                    label additions and removals since that id
//   - POST …/messages/{id}/modify                      addLabelIds / removeLabelIds (SENT and DRAFT can never be applied, an
//                                                      unknown label is 400, a draft takes no label change); recorded in the history
//   - POST …/messages/{id}/trash                       the body must be EMPTY; adds TRASH, removes INBOX
//   - POST …/drafts                                    {"message":{"raw","threadId"?}}: a draft with the DRAFT label
//   - POST …/messages/send                             {"raw","threadId"?}: the message is stored with the SENT label; the
//                                                      thread is honoured only when the message really belongs to it (the
//                                                      Subject matches and In-Reply-To names a message of the thread), as
//                                                      Gmail documents; otherwise it starts a thread of its own, silently,
//                                                      and `threadingMisses` counts it
// Scopes as documented: reads gmail.readonly or gmail.modify; modify, trash, drafts and send need gmail.modify (403
// insufficientPermissions otherwise). An unknown or expired token is 401 authError.
//
// FAULTS. `inject(route, …)`: 429 with a rate-limit reason (userRateLimitExceeded, rateLimitExceeded, or the
// "Mail sending" limit on a send) and Retry-After, 403 domainPolicy, 403 insufficientPermissions, 5xx: once or every time,
// before the request is processed or AFTER (it took effect and the answer is lost: the outcome-unknown case).
//
// WHAT IT REFUSES, LOUDLY (recorded in `violations`): a method other than GET or POST; any path outside the product's
// table (PUT/DELETE of anything, drafts/send, drafts update, untrash, batchModify, /upload/ paths, threads); a client secret
// anywhere in the request; a write whose body is not application/json (a trash with any body at all); a modify that names a
// label outside INBOX, UNREAD, STARRED and user labels, or the same label in both lists, or more than four in a list.
import { addressesOf, b64uDecode, b64uEncode, clientSecretIn, headerOf, json, ProviderAuth, text, utf8, parseMime, type Identity, type Recorded, type Violations } from './token-server';

const WHO = 'gmail';
const MODIFIABLE = ['INBOX', 'UNREAD', 'STARRED'];
const SYSTEM = ['INBOX', 'SENT', 'DRAFT', 'TRASH', 'SPAM', 'STARRED', 'UNREAD', 'IMPORTANT', 'CHAT', 'CATEGORY_UPDATES'];

export interface GmailMessage {
  id: string; threadId: string; labels: Set<string>; raw: string; internalDate: number;
}
export interface GmailLabelRec { id: string; name: string; type: 'system' | 'user' }
export interface GmailHistoryRec { id: string; messageId: string; added: string[]; removed: string[] }
export interface GmailCall { route: string | null; method: string; path: string; status: number; identity: string | null }
/** A message that went out: the raw message as submitted (`raw`), the recipients Gmail takes from its To, Cc and Bcc
 *  HEADERS ("Sends the specified message to the recipients in the To, Cc, and Bcc headers"), and the copy the recipients
 *  receive (`delivered`: Bcc removed). */
export interface GmailSent { id: string; threadId: string; raw: string; to: string[]; cc: string[]; bcc: string[]; delivered: string }
export interface GmailInjected {
  status: number; reason?: string; message?: string; retryAfter?: number; times?: number | 'every'; afterEffect?: boolean; method?: string;
}

const ROUTES = ['profile', 'labels', 'label', 'messages-list', 'message', 'message-raw', 'history', 'message-modify', 'message-trash', 'draft-create', 'message-send'] as const;
export type GmailRoute = (typeof ROUTES)[number];

export class GmailMailbox {
  readonly labels: GmailLabelRec[] = [];
  readonly messages = new Map<string, GmailMessage>();
  readonly drafts = new Map<string, string>();
  readonly history: GmailHistoryRec[] = [];
  readonly sent: GmailSent[] = [];
  readonly threadingMisses: { threadId: string; subject: string }[] = [];
  historyId = 1000;
  private seq = 0x18c2f0a100;

  constructor(readonly identity: Identity) {
    for (const id of ['INBOX', 'SENT', 'DRAFT', 'TRASH', 'SPAM', 'STARRED', 'UNREAD', 'IMPORTANT', 'CHAT', 'CATEGORY_UPDATES']) this.labels.push({ id, name: id, type: 'system' });
    this.labels.push({ id: 'Label_7', name: 'Clients/Acme', type: 'user' });
  }

  newId(): string {
    return (++this.seq).toString(16).padStart(16, '0');
  }

  /** Adds a message (default: unread, in the Inbox, a thread of its own); returns its id. */
  add(o: { raw: string; labels?: string[]; threadId?: string; internalDate?: number; id?: string }): string {
    const id = o.id ?? this.newId();
    this.messages.set(id, {
      id, threadId: o.threadId ?? id, labels: new Set(o.labels ?? ['INBOX', 'UNREAD']), raw: o.raw, internalDate: o.internalDate ?? Date.UTC(2026, 10, 1, 9, 0, 0) + this.seq,
    });
    return id;
  }
  message(id: string): GmailMessage | null {
    return this.messages.get(id) ?? null;
  }
  withLabel(label: string): GmailMessage[] {
    return [...this.messages.values()].filter((m) => m.labels.has(label));
  }
  change(id: string, add: string[], remove: string[]): void {
    const m = this.messages.get(id);
    if (m === undefined) return;
    const added = add.filter((l) => !m.labels.has(l));
    const removed = remove.filter((l) => m.labels.has(l));
    for (const l of added) m.labels.add(l);
    for (const l of removed) m.labels.delete(l);
    if (added.length + removed.length > 0) this.history.push({ id: String(++this.historyId), messageId: id, added, removed });
  }
}

export class GmailServer {
  readonly calls: GmailCall[] = [];
  private readonly boxes = new Map<string, GmailMailbox>();
  private readonly faults: { route: GmailRoute; f: GmailInjected; left: number | 'every' }[] = [];

  constructor(readonly auth: ProviderAuth, private readonly violations: Violations) {}

  mailbox(identityKey: string): GmailMailbox {
    let b = this.boxes.get(identityKey);
    if (b === undefined) {
      b = new GmailMailbox(this.auth.identity(identityKey));
      this.boxes.set(identityKey, b);
    }
    return b;
  }

  inject(route: GmailRoute, f: GmailInjected): void {
    this.faults.push({ route, f, left: f.times ?? 1 });
  }
  callsOf(route: GmailRoute, method?: string): GmailCall[] {
    return this.calls.filter((c) => c.route === route && (method === undefined || c.method === method));
  }

  private violate(what: string): void {
    this.violations.add(WHO, what);
  }

  private err(status: number, reason: string, message: string, headers: Record<string, string> = {}): Response {
    const domain = status === 429 || reason.toLowerCase().includes('ratelimit') ? 'usageLimits' : status === 401 ? 'global' : status === 404 ? 'global' : 'global';
    return json(status, { error: { code: status, message, errors: [{ message, domain, reason }], status: status === 401 ? 'UNAUTHENTICATED' : status === 403 ? 'PERMISSION_DENIED' : 'INVALID_ARGUMENT' } }, headers);
  }

  private classify(method: string, pathname: string): { route: GmailRoute; id: string | null } | null {
    const base = '/gmail/v1/users/me/';
    if (!pathname.startsWith(base)) return null;
    const rest = pathname.slice(base.length);
    let m: RegExpExecArray | null;
    if (rest === 'profile') return method === 'GET' ? { route: 'profile', id: null } : null;
    if (rest === 'labels') return method === 'GET' ? { route: 'labels', id: null } : null;
    if ((m = /^labels\/([A-Za-z0-9_-]{1,128})$/.exec(rest)) !== null) return method === 'GET' ? { route: 'label', id: m[1]! } : null;
    if (rest === 'messages') return method === 'GET' ? { route: 'messages-list', id: null } : null;
    if (rest === 'messages/send') return method === 'POST' ? { route: 'message-send', id: null } : null;
    if (rest === 'drafts') return method === 'POST' ? { route: 'draft-create', id: null } : null;
    if (rest === 'history') return method === 'GET' ? { route: 'history', id: null } : null;
    if ((m = /^messages\/([0-9a-f]{6,32})\/modify$/.exec(rest)) !== null) return method === 'POST' ? { route: 'message-modify', id: m[1]! } : null;
    if ((m = /^messages\/([0-9a-f]{6,32})\/trash$/.exec(rest)) !== null) return method === 'POST' ? { route: 'message-trash', id: m[1]! } : null;
    if ((m = /^messages\/([0-9a-f]{6,32})$/.exec(rest)) !== null) return method === 'GET' ? { route: 'message', id: m[1]! } : null;
    return null;
  }

  async fetch(r: Recorded): Promise<Response> {
    const path = r.url.pathname + r.url.search;
    const done = (res: Response, route: string | null, identity: string | null): Response => {
      this.calls.push({ route, method: r.method, path, status: res.status, identity });
      return res;
    };
    if (clientSecretIn(r)) this.violate(`a client secret in a request to ${r.url.pathname}`);
    if (r.method === 'PUT' || r.method === 'DELETE') this.violate(`${r.method} ${r.url.pathname} (no PUT and no DELETE anywhere; drafts are create-only)`);
    else if (r.method !== 'GET' && r.method !== 'POST') this.violate(`${r.method} ${r.url.pathname}`);
    if (/^\/upload\//i.test(r.url.pathname)) this.violate(`an /upload/ path: ${r.url.pathname}`);
    if (/untrash|batchModify|drafts\/send|\/threads/i.test(r.url.pathname)) this.violate(`${r.url.pathname} is no call of the product's table`);
    if (r.url.searchParams.has('uploadType')) this.violate(`an upload query: ${r.url.search}`);
    const hit = this.classify(r.method, r.url.pathname);
    if (hit === null) {
      if (!/^\/upload\//i.test(r.url.pathname) && r.method !== 'PUT' && r.method !== 'DELETE' && !/untrash|batchModify|drafts\/send|\/threads/i.test(r.url.pathname)) {
        this.violate(`${r.method} ${r.url.pathname} is outside the method-and-path table`);
      }
      return done(this.err(404, 'notFound', 'Requested entity was not found.'), null, null);
    }
    const tok = this.auth.bearer('google', r.headers.get('Authorization'));
    if (tok === 'missing' || tok === 'invalid') {
      return done(this.err(401, 'authError', 'Invalid Credentials', { 'WWW-Authenticate': 'Bearer realm="https://accounts.google.com/"' }), hit.route, null);
    }
    const write = ['message-modify', 'message-trash', 'draft-create', 'message-send'].includes(hit.route);
    if (!ProviderAuth.allows('google', tok.scopes, write ? 'write' : 'read')) {
      return done(this.err(403, 'insufficientPermissions', 'Request had insufficient authentication scopes.'), hit.route, tok.identity.key);
    }
    const box = this.mailbox(tok.identity.key);
    const fi = this.faults.findIndex((x) => x.route === hit.route && (x.f.method === undefined || x.f.method === r.method) && x.left !== 0);
    let after: Response | null = null;
    if (fi >= 0) {
      const x = this.faults[fi]!;
      if (x.left !== 'every') x.left -= 1;
      const f = x.f;
      let fault: Response;
      if (f.status === 429) {
        const send = hit.route === 'message-send';
        fault = this.err(429, f.reason ?? (send ? 'rateLimitExceeded' : 'userRateLimitExceeded'),
          f.message ?? (send ? 'Too many requests: User-rate limit exceeded (Mail sending). Retry after 2026-11-18T12:00:00.000Z' : 'User-rate limit exceeded.'),
          { 'Retry-After': String(f.retryAfter ?? 30) });
      } else if (f.status === 403) {
        fault = this.err(403, f.reason ?? 'domainPolicy', f.message ?? 'The domain administrators have disabled Gmail apps.');
      } else {
        fault = this.err(f.status, f.reason ?? 'backendError', f.message ?? 'Backend Error', f.retryAfter !== undefined ? { 'Retry-After': String(f.retryAfter) } : {});
      }
      if (f.afterEffect !== true) return done(fault, hit.route, tok.identity.key);
      after = fault;
    }
    const res = await this.handle(box, hit.route, hit.id, r);
    return done(after ?? res, hit.route, tok.identity.key);
  }

  private labelJson(box: GmailMailbox, l: GmailLabelRec, counts: boolean): Record<string, unknown> {
    const base: Record<string, unknown> = { id: l.id, name: l.name, type: l.type, ...(l.type === 'user' ? { messageListVisibility: 'show', labelListVisibility: 'labelShow' } : {}) };
    if (!counts) return base;
    const ms = box.withLabel(l.id);
    return { ...base, messagesTotal: ms.length, messagesUnread: ms.filter((m) => m.labels.has('UNREAD')).length, threadsTotal: new Set(ms.map((m) => m.threadId)).size,
      threadsUnread: new Set(ms.filter((m) => m.labels.has('UNREAD')).map((m) => m.threadId)).size };
  }

  private messageJson(m: GmailMessage, format: string, wanted: string[]): Record<string, unknown> {
    const p = parseMime(m.raw);
    const size = utf8(m.raw).byteLength;
    const common = { id: m.id, threadId: m.threadId, labelIds: [...m.labels] };
    if (format === 'minimal') return { ...common, snippet: p.body.trim().slice(0, 100), sizeEstimate: size, historyId: '1000', internalDate: String(m.internalDate) };
    if (format === 'raw') return { ...common, sizeEstimate: size, historyId: '1000', internalDate: String(m.internalDate), raw: b64uEncode(utf8(m.raw)) };
    const mimeType = (headerOf(p, 'Content-Type') ?? 'text/plain').split(';')[0]!.trim().toLowerCase();
    const headers = format === 'metadata' ? p.headers.filter((h) => wanted.includes(h.name.toLowerCase())) : p.headers;
    const payload: Record<string, unknown> = { partId: '', mimeType, filename: '', headers };
    if (format === 'full') {
      const body = utf8(p.body);
      payload.body = { size: body.byteLength, data: b64uEncode(body) };
      payload.parts = [];
    } else payload.body = { size: 0 };
    return { ...common, snippet: p.body.trim().slice(0, 100), sizeEstimate: size, historyId: '1000', internalDate: String(m.internalDate), payload };
  }

  private async handle(box: GmailMailbox, route: GmailRoute, id: string | null, r: Recorded): Promise<Response> {
    const q = r.url.searchParams;
    switch (route) {
      case 'profile':
        return json(200, { emailAddress: box.identity.address, messagesTotal: box.messages.size, threadsTotal: new Set([...box.messages.values()].map((m) => m.threadId)).size, historyId: String(box.historyId) });
      case 'labels':
        return json(200, { labels: box.labels.map((l) => this.labelJson(box, l, false)) });
      case 'label': {
        const l = box.labels.find((x) => x.id === id);
        return l === undefined ? this.err(404, 'notFound', 'Requested entity was not found.') : json(200, this.labelJson(box, l, true));
      }
      case 'messages-list': return this.list(box, q);
      case 'message':
      case 'message-raw': {
        const m = box.message(id ?? '');
        if (m === null) return this.err(404, 'notFound', 'Requested entity was not found.');
        const format = q.get('format') ?? 'full';
        if (!['minimal', 'metadata', 'raw', 'full'].includes(format)) return this.err(400, 'invalidArgument', 'Invalid format.');
        return json(200, this.messageJson(m, format, q.getAll('metadataHeaders').map((h) => h.toLowerCase())));
      }
      case 'history': {
        const start = Number(q.get('startHistoryId') ?? 0);
        const recs = box.history.filter((h) => Number(h.id) > start);
        return json(200, {
          history: recs.map((h) => ({
            id: h.id, messages: [{ id: h.messageId, threadId: box.message(h.messageId)?.threadId ?? h.messageId }],
            ...(h.added.length > 0 ? { labelsAdded: [{ message: { id: h.messageId }, labelIds: h.added }] } : {}),
            ...(h.removed.length > 0 ? { labelsRemoved: [{ message: { id: h.messageId }, labelIds: h.removed }] } : {}),
          })), historyId: String(box.historyId),
        });
      }
      case 'message-modify': return this.modify(box, id ?? '', r);
      case 'message-trash': return this.trash(box, id ?? '', r);
      case 'draft-create': return this.createDraft(box, r);
      case 'message-send': return this.send(box, r);
    }
  }

  private list(box: GmailMailbox, q: URLSearchParams): Response {
    let ms = [...box.messages.values()];
    const label = q.get('labelIds');
    if (label !== null) ms = ms.filter((m) => m.labels.has(label));
    else ms = ms.filter((m) => !m.labels.has('TRASH') && !m.labels.has('SPAM'));
    const terms = q.get('q') ?? '';
    for (const t of terms.match(/(?:[a-z]+:)?"[^"]*"|\S+/g) ?? []) {
      let m: RegExpExecArray | null;
      if (t === 'is:unread') ms = ms.filter((x) => x.labels.has('UNREAD'));
      else if (t === 'is:starred') ms = ms.filter((x) => x.labels.has('STARRED'));
      else if ((m = /^after:(\d+)$/.exec(t)) !== null) ms = ms.filter((x) => x.internalDate / 1000 > Number(m![1]));
      else if ((m = /^before:(\d+)$/.exec(t)) !== null) ms = ms.filter((x) => x.internalDate / 1000 < Number(m![1]));
      else {
        const f = /^(from|to|subject):(.*)$/.exec(t);
        const v = (f?.[2] ?? t).replace(/"/g, '').trim().toLowerCase();
        if (v === '') continue;
        ms = ms.filter((x) => (f !== null ? (headerOf(parseMime(x.raw), f[1]!) ?? '') : x.raw).toLowerCase().includes(v));
      }
    }
    ms.sort((a, b) => b.internalDate - a.internalDate || (a.id < b.id ? 1 : -1));
    const tok = q.get('pageToken');
    let offset = 0;
    if (tok !== null) {
      const m = /^FAKEpg(\d{1,6})$/.exec(tok);
      if (m === null) return this.err(400, 'invalidArgument', 'Invalid pageToken.');
      offset = Number(m[1]);
    }
    const max = Math.min(Number(q.get('maxResults') ?? 100) || 100, 500);
    const end = offset + max;
    return json(200, {
      messages: ms.slice(offset, end).map((m) => ({ id: m.id, threadId: m.threadId })), ...(end < ms.length ? { nextPageToken: `FAKEpg${end}` } : {}), resultSizeEstimate: ms.length,
    });
  }

  private jsonBody(r: Recorded, what: string): Record<string, unknown> | null {
    if (!(r.headers.get('Content-Type') ?? '').toLowerCase().startsWith('application/json')) this.violate(`${what} without Content-Type application/json`);
    try {
      const v: unknown = JSON.parse(text(r.bytes));
      return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
    } catch {
      return null;
    }
  }

  private modify(box: GmailMailbox, id: string, r: Recorded): Response {
    const body = this.jsonBody(r, 'modify');
    if (body === null) return this.err(400, 'invalidArgument', 'Invalid JSON payload received.');
    const add = Array.isArray(body.addLabelIds) ? (body.addLabelIds as unknown[]) : [];
    const remove = Array.isArray(body.removeLabelIds) ? (body.removeLabelIds as unknown[]) : [];
    const keysOk = Object.keys(body).every((k) => k === 'addLabelIds' || k === 'removeLabelIds');
    const strings = [...add, ...remove].every((x) => typeof x === 'string');
    const userLabel = (l: string): boolean => /^Label_[0-9]{1,20}$/.test(l);
    const known = (l: string): boolean => box.labels.some((x) => x.id === l);
    if (!keysOk || !strings || add.length > 4 || remove.length > 4 || (add as string[]).some((l) => remove.includes(l))
      || [...(add as string[]), ...(remove as string[])].some((l) => !MODIFIABLE.includes(l) && !userLabel(l))) {
      this.violate(`a modify outside the closed label rules: ${text(r.bytes).slice(0, 120)}`);
    }
    if (!strings) return this.err(400, 'invalidArgument', 'Invalid JSON payload received.');
    for (const l of [...(add as string[]), ...(remove as string[])]) {
      if (!known(l)) return this.err(400, 'invalidArgument', `Invalid label: ${l}`);
    }
    for (const l of add as string[]) if (l === 'SENT' || l === 'DRAFT') return this.err(400, 'invalidArgument', `Invalid label: ${l}`);
    const m = box.message(id);
    if (m === null) return this.err(404, 'notFound', 'Requested entity was not found.');
    if (m.labels.has('DRAFT') && add.length > 0) return this.err(400, 'failedPrecondition', "Precondition check failed. You can't apply labels to draft messages.");
    box.change(id, add as string[], remove as string[]);
    return json(200, { id: m.id, threadId: m.threadId, labelIds: [...m.labels] });
  }

  private trash(box: GmailMailbox, id: string, r: Recorded): Response {
    if (r.bytes.byteLength > 0) {
      this.violate(`a trash with a body (${r.bytes.byteLength} bytes): the request body must be empty`);
      return this.err(400, 'invalidArgument', 'Request body must be empty.');
    }
    const m = box.message(id);
    if (m === null) return this.err(404, 'notFound', 'Requested entity was not found.');
    box.change(id, ['TRASH'], ['INBOX']);
    return json(200, { id: m.id, threadId: m.threadId, labelIds: [...m.labels] });
  }

  private rawOf(body: Record<string, unknown> | null, field: Record<string, unknown> | null): { raw: string; threadId: string | null } | Response {
    const src = field ?? body;
    if (src === null || typeof src.raw !== 'string') return this.err(400, 'invalidArgument', 'Invalid value at \'message.raw\'.');
    const bytes = b64uDecode(src.raw);
    if (bytes === null || bytes.byteLength === 0) return this.err(400, 'invalidArgument', 'Invalid value at \'message.raw\' (TYPE_BYTES), Base64 decoding failed.');
    const t = src.threadId;
    return { raw: text(bytes), threadId: typeof t === 'string' ? t : null };
  }

  private createDraft(box: GmailMailbox, r: Recorded): Response {
    const body = this.jsonBody(r, 'drafts.create');
    const message = body !== null && body.message !== null && typeof body.message === 'object' ? (body.message as Record<string, unknown>) : null;
    if (body === null || message === null || Object.keys(body).some((k) => k !== 'message')) {
      this.violate(`a drafts.create body outside {"message":{"raw","threadId"?}}: ${text(r.bytes).slice(0, 80)}`);
      return this.err(400, 'invalidArgument', 'Invalid JSON payload received.');
    }
    const got = this.rawOf(null, message);
    if (got instanceof Response) return got;
    let threadId: string | null = null;
    if (got.threadId !== null) {
      const thread = [...box.messages.values()].find((m) => m.threadId === got.threadId);
      if (thread === undefined) return this.err(404, 'notFound', 'Requested entity was not found.');
      threadId = got.threadId;
    }
    const id = box.add({ raw: got.raw, labels: ['DRAFT'], ...(threadId !== null ? { threadId } : {}) });
    const draftId = `r${box.newId().slice(-12)}`;
    box.drafts.set(draftId, id);
    const m = box.message(id)!;
    return json(200, { id: draftId, message: { id: m.id, threadId: m.threadId, labelIds: [...m.labels] } });
  }

  private send(box: GmailMailbox, r: Recorded): Response {
    const body = this.jsonBody(r, 'messages.send');
    if (body === null || Object.keys(body).some((k) => k !== 'raw' && k !== 'threadId')) {
      this.violate(`a messages.send body outside {"raw","threadId"?}: ${text(r.bytes).slice(0, 80)}`);
      return this.err(400, 'invalidArgument', 'Invalid JSON payload received.');
    }
    const got = this.rawOf(body, null);
    if (got instanceof Response) return got;
    const p = parseMime(got.raw);
    const to = addressesOf(headerOf(p, 'To'));
    const cc = addressesOf(headerOf(p, 'Cc'));
    const bcc = addressesOf(headerOf(p, 'Bcc'));
    if (to.length + cc.length + bcc.length === 0) return this.err(400, 'invalidArgument', 'Recipient address required');
    const from = addressesOf(headerOf(p, 'From'))[0] ?? '';
    if (from.toLowerCase() !== box.identity.address.toLowerCase()) {
      this.violate(`a message sent from ${from}, not the mailbox's ${box.identity.address}`);
    }
    let threadId: string | undefined;
    if (got.threadId !== null) {
      const thread = [...box.messages.values()].filter((m) => m.threadId === got.threadId);
      if (thread.length === 0) return this.err(404, 'notFound', 'Requested entity was not found.');
      const strip = (s: string): string => s.replace(/^((re|fwd?|aw):\s*)+/i, '').trim().toLowerCase();
      const subject = strip(headerOf(p, 'Subject') ?? '');
      const refs = `${headerOf(p, 'In-Reply-To') ?? ''} ${headerOf(p, 'References') ?? ''}`;
      const matches = thread.some((m) => {
        const mp = parseMime(m.raw);
        const mid = headerOf(mp, 'Message-ID');
        return strip(headerOf(mp, 'Subject') ?? '') === subject && mid !== null && refs.includes(mid);
      });
      if (matches) threadId = got.threadId;
      else box.threadingMisses.push({ threadId: got.threadId, subject });
    }
    const id = box.add({ raw: got.raw, labels: ['SENT'], ...(threadId !== undefined ? { threadId } : {}) });
    const m = box.message(id)!;
    box.sent.push({ id, threadId: m.threadId, raw: got.raw, to, cc, bcc, delivered: withoutBccHeader(got.raw) });
    return json(200, { id: m.id, threadId: m.threadId, labelIds: [...m.labels] });
  }
}

/** A MIME message with its Bcc header field (and its folded continuation lines) removed: what a recipient receives. */
function withoutBccHeader(raw: string): string {
  const m = /\r?\n\r?\n/.exec(raw);
  const head = m === null ? raw : raw.slice(0, m.index);
  const rest = m === null ? '' : raw.slice(m.index);
  const out: string[] = [];
  let dropping = false;
  for (const line of head.split(/\r\n|\n/)) {
    if (/^[ \t]/.test(line)) {
      if (!dropping) out.push(line);
      continue;
    }
    dropping = /^bcc:/i.test(line);
    if (!dropping) out.push(line);
  }
  return out.join('\r\n') + rest;
}

void SYSTEM;
