// A scripted Microsoft Graph (v1.0) mailbox server for the end-to-end tests (S2): graph.microsoft.com as the Worker's
// egress reaches it. Test code; every value is a fixture (example.com-style addresses, ids that only look like Graph's).
//
// STATEFUL. One mailbox per signed-in identity (`mailbox(identityKey)`), found from the access token the request carries
// (the token server, token-server.ts, issued it and knows its scopes). A mailbox has the well-known folders (with or
// without `archive`: whether personal Outlook.com mailboxes have it is UNCONFIRMED at Microsoft, so both are scripted), a
// user folder with a child, and messages. What changes is real state the next request sees:
//   - GET  /v1.0/me                                   the signed-in user (Mail scopes are not needed, User.Read is)
//   - GET  /v1.0/me/mailFolders, /{id}/childFolders   listing with paging links ($skiptoken)
//   - GET  /v1.0/me/mailFolders/{well-known name|id}  one folder (the well-known name of a role the mailbox lacks: 404)
//   - GET  /v1.0/me/mailFolders/{id}/messages         $filter / $orderby / $search / $top / $skip paging, $select, $expand
//   - GET  /v1.0/me/messages/{id}, …/$value, …/attachments
//   - POST /v1.0/me/messages            create a DRAFT from base64 MIME (Content-Type text/plain): 201 with the message,
//                                       saved in Drafts; a body that is not base64: 400 ErrorMimeContentInvalidBase64String
//   - POST /v1.0/me/messages/{id}/move  {"destinationId"}: 201 with the moved message; the id stays when the request asks
//                                       for immutable ids (Prefer: IdType="ImmutableId", which the egress always sets),
//                                       otherwise a NEW id (and the old one is gone)
//   - PATCH /v1.0/me/messages/{id}      isRead and flag.flagStatus: 200 with the message
//   - POST /v1.0/me/messages/{id}/send  202 with no body; the draft leaves Drafts for Sent Items (the same id under
//                                       immutable ids); `sent` records what went out
// Scopes are enforced the way Graph documents them: reads Mail.Read or Mail.ReadWrite, create/move/PATCH Mail.ReadWrite,
// send Mail.Send (403 ErrorAccessDenied otherwise). An unknown, expired or revoked token is 401 InvalidAuthenticationToken.
//
// FAULTS. `inject(route, …)`: throttling (429 with Retry-After in seconds) and 5xx per route, once or for every call,
// either before the request is processed or AFTER (the request took effect and the answer is lost: the outcome-unknown case).
//
// WHAT IT REFUSES, LOUDLY (recorded in `violations`, which the test checks): a method other than GET, POST or PATCH; any
// path outside the product's table (including /sendMail, /upload/ paths, GET /me/messages, a PUT or DELETE of anything); a
// client secret anywhere in the request; a missing or different `Prefer: IdType="ImmutableId"`; a draft body that is not
// text/plain base64 MIME; a move or PATCH body that is not application/json with the closed key set; a send with a body; a
// move INTO Drafts, Sent Items or Outbox (protected destinations); a message sent from an address that is not the mailbox's.
import { addressesOf, b64Decode, clientSecretIn, headerOf, json, nameAddress, parseMime, ProviderAuth, text, utf8, type Identity, type Recorded, type Violations } from './token-server';

const WHO = 'graph';
const WELL_KNOWN = ['inbox', 'drafts', 'sentitems', 'deleteditems', 'junkemail', 'outbox', 'archive'] as const;
type Wk = (typeof WELL_KNOWN)[number];
const PROTECTED: readonly string[] = ['drafts', 'sentitems', 'outbox'];
const MIME_MAX = 4_000_000;

export interface GraphFolder { id: string; name: string; parent: string | null; wk: Wk | null }
export interface GraphMessage {
  id: string; folder: string; raw: string; received: string; read: boolean; flag: 'notFlagged' | 'flagged' | 'complete'; draft: boolean; internetMessageId: string;
}
/** A message that went out: the draft's MIME as Graph holds it (`raw`, Bcc included: the Sent Items copy keeps its
 *  bccRecipients), the recipients taken from its To, Cc and Bcc HEADERS (Graph's MIME send has no envelope), and the copy
 *  the recipients receive (`delivered`: Bcc removed, as Graph does before delivery). */
export interface GraphSent { id: string; raw: string; to: string[]; cc: string[]; bcc: string[]; at: string; delivered: string }
export interface GraphCall { route: string | null; method: string; path: string; status: number; identity: string | null }
export interface Injected {
  status: number; retryAfter?: number; times?: number | 'every';
  /** The request takes effect (a draft is created, a message moves, a send happens) and THEN the answer is the fault. */
  afterEffect?: boolean; method?: string;
}

const ROUTES = ['me', 'folders', 'folder-children', 'well-known', 'folder-get', 'messages-list', 'message-meta', 'message-raw', 'attachments',
  'draft-create', 'message-move', 'message-flags', 'message-send'] as const;
export type GraphRoute = (typeof ROUTES)[number];

const isWk = (s: string): s is Wk => (WELL_KNOWN as readonly string[]).includes(s);

function ms(n: number): string {
  return new Date(Date.UTC(2026, 10, 1, 9, 0, 0) + n * 3_600_000).toISOString().replace('.000Z', 'Z');
}

export class GraphMailbox {
  readonly folders: GraphFolder[] = [];
  readonly messages = new Map<string, GraphMessage>();
  readonly sent: GraphSent[] = [];
  readonly created: { id: string; raw: string }[] = [];
  private seq = 0;

  constructor(readonly identity: Identity, o: { archive?: boolean } = {}) {
    const f = (name: string, wk: Wk | null, parent: string | null = null): GraphFolder => {
      const x = { id: `AQMkADFAKEfolder${String(++this.seq).padStart(3, '0')}${wk ?? name.slice(0, 3)}`, name, parent, wk };
      this.folders.push(x);
      return x;
    };
    f('Inbox', 'inbox'); f('Drafts', 'drafts'); f('Sent Items', 'sentitems'); f('Deleted Items', 'deleteditems'); f('Junk Email', 'junkemail');
    f('Outbox', 'outbox');
    if (o.archive !== false) f('Archive', 'archive');
    const projects = f('Projects', null);
    f('Clients', null, projects.id);
  }

  folderByWk(wk: string): GraphFolder | null {
    return this.folders.find((x) => x.wk === wk) ?? null;
  }
  folderById(id: string): GraphFolder | null {
    return this.folders.find((x) => x.id === id) ?? null;
  }
  /** A folder of the request: a well-known name the mailbox has, or a folder id. */
  folderOf(ref: string): GraphFolder | null {
    return isWk(ref) ? this.folderByWk(ref) : this.folderById(ref);
  }
  inFolder(ref: string): GraphMessage[] {
    const f = this.folderOf(ref);
    return f === null ? [] : [...this.messages.values()].filter((m) => m.folder === f.id);
  }
  message(id: string): GraphMessage | null {
    return this.messages.get(id) ?? null;
  }

  /** Adds a message (default: unread, in the Inbox); returns its id. */
  add(o: { folder?: string; raw: string; received?: string; read?: boolean; flag?: GraphMessage['flag']; draft?: boolean; id?: string }): string {
    const folder = this.folderOf(o.folder ?? 'inbox');
    if (folder === null) throw new Error(`graph-server: no folder ${o.folder ?? 'inbox'}`);
    const id = o.id ?? this.newId();
    const p = parseMime(o.raw);
    this.messages.set(id, {
      id, folder: folder.id, raw: o.raw, received: o.received ?? ms(this.seq), read: o.read ?? false, flag: o.flag ?? 'notFlagged', draft: o.draft ?? false,
      internetMessageId: headerOf(p, 'Message-ID') ?? `<fake-${id}@example.org>`,
    });
    return id;
  }
  newId(): string {
    return `AAMkAGI2FAKE${String(++this.seq).padStart(5, '0')}AAA=`;
  }
}

export interface GraphOptions { pageSize?: number }

export class GraphServer {
  readonly calls: GraphCall[] = [];
  private readonly boxes = new Map<string, GraphMailbox>();
  private readonly faults: { route: GraphRoute; f: Injected; left: number | 'every' }[] = [];
  pageSize: number | null;

  constructor(readonly auth: ProviderAuth, private readonly violations: Violations, o: GraphOptions = {}) {
    this.pageSize = o.pageSize ?? null;
  }

  /** The mailbox of a scripted Microsoft identity (created on first use; `archive: false` for a mailbox without the folder). */
  mailbox(identityKey: string, o: { archive?: boolean } = {}): GraphMailbox {
    let b = this.boxes.get(identityKey);
    if (b === undefined) {
      b = new GraphMailbox(this.auth.identity(identityKey), o);
      this.boxes.set(identityKey, b);
    }
    return b;
  }

  /** The next call(s) of `route` answer a fault (see Injected). */
  inject(route: GraphRoute, f: Injected): void {
    this.faults.push({ route, f, left: f.times ?? 1 });
  }
  callsOf(route: GraphRoute, method?: string): GraphCall[] {
    return this.calls.filter((c) => c.route === route && (method === undefined || c.method === method));
  }

  private violate(what: string): void {
    this.violations.add(WHO, what);
  }

  private err(status: number, code: string, message: string, headers: Record<string, string> = {}): Response {
    return json(status, { error: { code, message, innerError: { date: '2026-11-18T10:00:00', 'request-id': 'FAKE-request-id', 'client-request-id': 'FAKE-client-request-id' } } }, headers);
  }

  private classify(method: string, pathname: string): { route: GraphRoute; ref: string | null } | null {
    let m: RegExpExecArray | null;
    if (pathname === '/v1.0/me') return method === 'GET' ? { route: 'me', ref: null } : null;
    if (pathname === '/v1.0/me/mailFolders') return method === 'GET' ? { route: 'folders', ref: null } : null;
    if ((m = /^\/v1\.0\/me\/mailFolders\/([^/]+)\/childFolders$/.exec(pathname)) !== null) return method === 'GET' ? { route: 'folder-children', ref: dec(m[1]) } : null;
    if ((m = /^\/v1\.0\/me\/mailFolders\/([^/]+)\/messages$/.exec(pathname)) !== null) return method === 'GET' ? { route: 'messages-list', ref: dec(m[1]) } : null;
    if ((m = /^\/v1\.0\/me\/mailFolders\/([^/]+)$/.exec(pathname)) !== null) {
      const ref = dec(m[1]);
      return method === 'GET' ? { route: isWk(ref) ? 'well-known' : 'folder-get', ref } : null;
    }
    if (pathname === '/v1.0/me/messages') return method === 'POST' ? { route: 'draft-create', ref: null } : null;
    if ((m = /^\/v1\.0\/me\/messages\/([^/]+)\/\$value$/.exec(pathname)) !== null) return method === 'GET' ? { route: 'message-raw', ref: dec(m[1]) } : null;
    if ((m = /^\/v1\.0\/me\/messages\/([^/]+)\/attachments$/.exec(pathname)) !== null) return method === 'GET' ? { route: 'attachments', ref: dec(m[1]) } : null;
    if ((m = /^\/v1\.0\/me\/messages\/([^/]+)\/move$/.exec(pathname)) !== null) return method === 'POST' ? { route: 'message-move', ref: dec(m[1]) } : null;
    if ((m = /^\/v1\.0\/me\/messages\/([^/]+)\/send$/.exec(pathname)) !== null) return method === 'POST' ? { route: 'message-send', ref: dec(m[1]) } : null;
    if ((m = /^\/v1\.0\/me\/messages\/([^/]+)$/.exec(pathname)) !== null) {
      if (method === 'GET') return { route: 'message-meta', ref: dec(m[1]) };
      if (method === 'PATCH') return { route: 'message-flags', ref: dec(m[1]) };
    }
    return null;
  }

  /** The whole server: one request in, one response out. */
  async fetch(r: Recorded): Promise<Response> {
    const path = r.url.pathname + r.url.search;
    const done = (res: Response, route: GraphRoute | null, identity: string | null): Response => {
      this.calls.push({ route, method: r.method, path, status: res.status, identity });
      return res;
    };
    if (clientSecretIn(r)) this.violate(`a client secret in a request to ${r.url.pathname}`);
    if (r.method === 'PUT' || r.method === 'DELETE') this.violate(`${r.method} ${r.url.pathname} (no PUT and no DELETE anywhere)`);
    else if (r.method !== 'GET' && r.method !== 'POST' && r.method !== 'PATCH') this.violate(`${r.method} ${r.url.pathname}`);
    if (/\/sendMail\b/i.test(r.url.pathname)) this.violate(`/sendMail (a send is create-draft then /send): ${r.url.pathname}`);
    if (/\/upload/i.test(r.url.pathname) || /createUploadSession/i.test(r.url.pathname)) this.violate(`an upload path: ${r.url.pathname}`);
    const hit = this.classify(r.method, r.url.pathname);
    if (hit === null) {
      if (!/\/sendMail\b|\/upload|createUploadSession/i.test(r.url.pathname) && r.method !== 'PUT' && r.method !== 'DELETE') {
        this.violate(`${r.method} ${r.url.pathname} is outside the method-and-path table`);
      }
      return done(this.err(404, 'ErrorInvalidRequest', 'Unknown request.'), null, null);
    }
    const prefer = r.headers.get('Prefer');
    if (prefer !== 'IdType="ImmutableId"') this.violate(`Prefer: ${prefer ?? '(absent)'} (the egress always asks for immutable ids)`);
    const tok = this.auth.bearer('microsoft', r.headers.get('Authorization'));
    if (tok === 'missing' || tok === 'invalid') {
      return done(this.err(401, 'InvalidAuthenticationToken', 'Access token has expired or is not yet valid.', { 'WWW-Authenticate': 'Bearer realm="", authorization_uri="https://login.microsoftonline.com/common/oauth2/authorize"' }), hit.route, null);
    }
    const need = hit.route === 'me' ? 'identity' : hit.route === 'message-send' ? 'send' : ['draft-create', 'message-move', 'message-flags'].includes(hit.route) ? 'write' : 'read';
    if (!ProviderAuth.allows('microsoft', tok.scopes, need)) {
      return done(this.err(403, 'ErrorAccessDenied', 'Access is denied. Check credentials and try again.'), hit.route, tok.identity.key);
    }
    const box = this.mailbox(tok.identity.key);
    const fi = this.faults.findIndex((x) => x.route === hit.route && (x.f.method === undefined || x.f.method === r.method) && x.left !== 0);
    let after: Response | null = null;
    if (fi >= 0) {
      const x = this.faults[fi]!;
      if (x.left !== 'every') x.left -= 1;
      const fault = x.f.status === 429
        ? this.err(429, 'TooManyRequests', 'Please retry again later.', { 'Retry-After': String(x.f.retryAfter ?? 30) })
        : this.err(x.f.status, x.f.status === 503 ? 'ServiceNotAvailable' : 'InternalServerError', 'The service is temporarily unavailable.',
          x.f.retryAfter !== undefined ? { 'Retry-After': String(x.f.retryAfter) } : {});
      if (x.f.afterEffect !== true) return done(fault, hit.route, tok.identity.key);
      after = fault;
    }
    const res = this.handle(box, hit.route, hit.ref, r);
    return done(after ?? res, hit.route, tok.identity.key);
  }

  // ---------------------------------------------------------------------------------------------------------------

  private top(q: URLSearchParams, dflt: number): number {
    const t = Number(q.get('$top') ?? dflt);
    const n = Number.isInteger(t) && t > 0 ? t : dflt;
    return this.pageSize === null ? n : Math.min(n, this.pageSize);
  }

  private messageJson(box: GraphMailbox, m: GraphMessage, select: string[] | null, expandSize: boolean): Record<string, unknown> {
    const p = parseMime(m.raw);
    const one = (h: string): unknown => {
      const v = headerOf(p, h);
      return v === null ? null : { emailAddress: nameAddress(v) };
    };
    const list = (h: string): unknown[] => addressesOf(headerOf(p, h)).map((a) => ({ emailAddress: { name: a, address: a } }));
    const body = p.body.trim();
    const all: Record<string, unknown> = {
      id: m.id, parentFolderId: m.folder, receivedDateTime: m.received, sentDateTime: m.received, createdDateTime: m.received,
      subject: headerOf(p, 'Subject') ?? '', bodyPreview: body.slice(0, 255), isRead: m.read, isDraft: m.draft, flag: { flagStatus: m.flag },
      hasAttachments: false, internetMessageId: m.internetMessageId, conversationId: `FAKE-conv-${m.internetMessageId.replace(/\W+/g, '').slice(0, 24)}`,
      from: one('From'), toRecipients: list('To'), ccRecipients: list('Cc'), bccRecipients: list('Bcc'), replyTo: [],
      body: { contentType: /text\/html/i.test(headerOf(p, 'Content-Type') ?? '') ? 'html' : 'text', content: body },
      internetMessageHeaders: p.headers.map((h) => ({ name: h.name, value: h.value })),
    };
    void box;
    const out: Record<string, unknown> = {};
    const keys = select ?? ['id', 'parentFolderId', 'receivedDateTime', 'sentDateTime', 'createdDateTime', 'subject', 'bodyPreview', 'isRead', 'isDraft', 'flag', 'hasAttachments',
      'internetMessageId', 'conversationId', 'from', 'toRecipients', 'ccRecipients', 'bccRecipients', 'replyTo', 'body'];
    for (const k of keys) if (k in all) out[k] = all[k];
    if (expandSize) out.singleValueExtendedProperties = [{ id: 'Integer 0xe08', value: String(utf8(m.raw).byteLength) }];
    return out;
  }

  private folderJson(box: GraphMailbox, f: GraphFolder): Record<string, unknown> {
    const ms_ = [...box.messages.values()].filter((m) => m.folder === f.id);
    return {
      id: f.id, displayName: f.name, parentFolderId: f.parent ?? 'AQMkADFAKErootfolder', childFolderCount: box.folders.filter((x) => x.parent === f.id).length,
      unreadItemCount: ms_.filter((m) => !m.read).length, totalItemCount: ms_.length, isHidden: false,
    };
  }

  private page<T>(q: URLSearchParams, items: readonly T[], top: number, style: 'skiptoken' | 'skip', base: string): { items: T[]; next: string | null } {
    const tok = q.get('$skiptoken');
    const offset = tok !== null ? Number(/^FAKEtok(\d{1,6})$/.exec(tok)?.[1] ?? 0) : Number(q.get('$skip') ?? 0) || 0;
    const end = offset + top;
    const slice = items.slice(offset, end);
    if (end >= items.length) return { items: slice, next: null };
    const nq = new URLSearchParams();
    for (const [k, v] of q) if (k !== '$skiptoken' && k !== '$skip') nq.set(k, v);
    nq.set('$top', String(top));
    if (style === 'skiptoken') nq.set('$skiptoken', `FAKEtok${end}`);
    else nq.set('$skip', String(end));
    return { items: slice, next: `https://graph.microsoft.com${base}?${nq.toString()}` };
  }

  private handle(box: GraphMailbox, route: GraphRoute, ref: string | null, r: Recorded): Response {
    const q = r.url.searchParams;
    switch (route) {
      case 'me': {
        const id = box.identity;
        const sel = (q.get('$select') ?? '').split(',').filter((s) => s.length > 0);
        const all: Record<string, unknown> = {
          id: id.meId ?? id.oid, displayName: id.displayName, mail: id.address, userPrincipalName: id.address, givenName: id.displayName, surname: null,
        };
        const out: Record<string, unknown> = {};
        for (const k of sel.length > 0 ? sel : Object.keys(all)) if (k in all) out[k] = all[k];
        return json(200, { '@odata.context': 'https://graph.microsoft.com/v1.0/$metadata#users(id,mail,userPrincipalName)/$entity', ...out });
      }
      case 'folders':
      case 'folder-children': {
        const parent = route === 'folders' ? null : box.folderOf(ref ?? '');
        if (route === 'folder-children' && parent === null) return this.err(404, 'ErrorItemNotFound', 'The specified object was not found in the store.');
        // Every folder, Outbox included, as real Graph lists it (S2, review finding C-3: it was hidden here, which hid the
        // gap that a listed Outbox carried no role and could be named as a move destination).
        const all = box.folders.filter((f) => f.parent === (parent?.id ?? null));
        const base = parent === null ? '/v1.0/me/mailFolders' : `/v1.0/me/mailFolders/${encodeURIComponent(parent.id)}/childFolders`;
        const p = this.page(q, all, this.top(q, 10), 'skiptoken', base);
        return json(200, { value: p.items.map((f) => this.folderJson(box, f)), ...(p.next !== null ? { '@odata.nextLink': p.next } : {}) });
      }
      case 'well-known':
      case 'folder-get': {
        const f = box.folderOf(ref ?? '');
        if (f === null) return this.err(404, 'ErrorItemNotFound', 'The specified folder could not be found in the store.');
        const sel = (q.get('$select') ?? '').split(',').filter((s) => s.length > 0);
        const j = this.folderJson(box, f);
        const out: Record<string, unknown> = {};
        for (const k of sel.length > 0 ? sel : Object.keys(j)) if (k in j) out[k] = j[k];
        return json(200, out);
      }
      case 'messages-list': {
        const f = box.folderOf(ref ?? '');
        if (f === null) return this.err(404, 'ErrorItemNotFound', 'The specified folder could not be found in the store.');
        let list = [...box.messages.values()].filter((m) => m.folder === f.id);
        const filter = q.get('$filter');
        const search = q.get('$search');
        if (filter !== null && search !== null) return this.err(400, 'ErrorInvalidRequest', 'The $search query parameter cannot be combined with $filter.');
        if (filter !== null) {
          for (const clause of filter.split(/\s+and\s+/)) {
            let m: RegExpExecArray | null;
            if ((m = /^receivedDateTime ge (\S+)$/.exec(clause)) !== null) list = list.filter((x) => Date.parse(x.received) >= Date.parse(m![1]!));
            else if ((m = /^receivedDateTime lt (\S+)$/.exec(clause)) !== null) list = list.filter((x) => Date.parse(x.received) < Date.parse(m![1]!));
            else if (clause === 'isRead eq false') list = list.filter((x) => !x.read);
            else if (clause === "flag/flagStatus eq 'flagged'") list = list.filter((x) => x.flag === 'flagged');
            else return this.err(400, 'ErrorInvalidProperty', 'The filter expression is not supported.');
          }
        }
        if (search !== null) {
          const words = search.replace(/^"|"$/g, '').split(' ').filter((w) => w.length > 0 && !/^received[<>]=?/.test(w));
          list = list.filter((x) => {
            const p = parseMime(x.raw);
            return words.every((w) => {
              const m = /^(from|to|subject):(.*)$/.exec(w);
              if (m !== null) return (headerOf(p, m[1]!) ?? '').toLowerCase().includes(m[2]!.toLowerCase());
              return `${x.raw}`.toLowerCase().includes(w.toLowerCase());
            });
          });
        }
        list.sort((a, b) => Date.parse(b.received) - Date.parse(a.received) || (a.id < b.id ? -1 : 1));
        const sel = (q.get('$select') ?? '').split(',').filter((s) => s.length > 0);
        const expand = (q.get('$expand') ?? '').includes('singleValueExtendedProperties');
        const base = `/v1.0/me/mailFolders/${encodeURIComponent(ref ?? '')}/messages`;
        const p = this.page(q, list, this.top(q, 10), 'skip', base);
        return json(200, { value: p.items.map((m) => this.messageJson(box, m, sel.length > 0 ? sel : null, expand)), ...(p.next !== null ? { '@odata.nextLink': p.next } : {}) });
      }
      case 'message-meta': {
        const m = box.message(ref ?? '');
        if (m === null) return this.err(404, 'ErrorItemNotFound', 'The specified object was not found in the store.');
        const sel = (q.get('$select') ?? '').split(',').filter((s) => s.length > 0);
        return json(200, this.messageJson(box, m, sel.length > 0 ? sel : null, (q.get('$expand') ?? '').includes('singleValueExtendedProperties')));
      }
      case 'message-raw': {
        const m = box.message(ref ?? '');
        if (m === null) return this.err(404, 'ErrorItemNotFound', 'The specified object was not found in the store.');
        return new Response(utf8(m.raw), { status: 200, headers: { 'Content-Type': 'text/plain' } });
      }
      case 'attachments': {
        const m = box.message(ref ?? '');
        if (m === null) return this.err(404, 'ErrorItemNotFound', 'The specified object was not found in the store.');
        return json(200, { value: [] });
      }
      case 'draft-create': return this.createDraft(box, r);
      case 'message-move': return this.move(box, ref ?? '', r);
      case 'message-flags': return this.patch(box, ref ?? '', r);
      case 'message-send': return this.send(box, ref ?? '', r);
    }
  }

  private createDraft(box: GraphMailbox, r: Recorded): Response {
    const ct = (r.headers.get('Content-Type') ?? '').toLowerCase();
    if (!ct.startsWith('text/plain')) this.violate(`draft create with Content-Type ${ct || '(none)'} (text/plain carries MIME)`);
    if (r.bytes.byteLength > MIME_MAX) return this.err(413, 'ErrorMessageSizeExceeded', 'The request body is too large.');
    const bytes = b64Decode(text(r.bytes));
    if (bytes === null) return this.err(400, 'ErrorMimeContentInvalidBase64String', 'Invalid base64 string for MIME content.');
    const raw = text(bytes);
    const p = parseMime(raw);
    if (headerOf(p, 'Subject') === null && headerOf(p, 'To') === null) return this.err(400, 'ErrorMimeContentInvalid', 'Invalid MIME content.');
    const id = box.add({ folder: 'drafts', raw, read: true, draft: true, received: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z') });
    box.created.push({ id, raw });
    return json(201, this.messageJson(box, box.message(id)!, null, false), { Location: `https://graph.microsoft.com/v1.0/me/messages('${id}')` });
  }

  private move(box: GraphMailbox, id: string, r: Recorded): Response {
    if (!(r.headers.get('Content-Type') ?? '').toLowerCase().startsWith('application/json')) this.violate('move without Content-Type application/json');
    let body: unknown;
    try {
      body = JSON.parse(text(r.bytes));
    } catch {
      return this.err(400, 'ErrorInvalidRequest', 'Invalid JSON.');
    }
    const keys = body !== null && typeof body === 'object' ? Object.keys(body) : [];
    const dest = (body as { destinationId?: unknown } | null)?.destinationId;
    if (keys.length !== 1 || typeof dest !== 'string') {
      this.violate(`a move body outside {"destinationId": string}: ${text(r.bytes).slice(0, 80)}`);
      return this.err(400, 'ErrorInvalidRequest', 'The request is malformed.');
    }
    if (PROTECTED.includes(dest.toLowerCase())) this.violate(`a move INTO the protected folder ${dest}`);
    const m = box.message(id);
    if (m === null) return this.err(404, 'ErrorItemNotFound', 'The specified object was not found in the store.');
    const target = box.folderOf(dest);
    if (target === null) {
      return isWk(dest) ? this.err(404, 'ErrorItemNotFound', 'The specified folder could not be found in the store.') : this.err(400, 'ErrorInvalidIdMalformed', 'Id is malformed.');
    }
    if (target.wk !== null && PROTECTED.includes(target.wk)) this.violate(`a move INTO the protected folder ${target.name}`);
    const immutable = r.headers.get('Prefer') === 'IdType="ImmutableId"';
    box.messages.delete(id);
    const next = immutable ? id : box.newId();
    box.messages.set(next, { ...m, id: next, folder: target.id });
    return json(201, this.messageJson(box, box.message(next)!, null, false));
  }

  private patch(box: GraphMailbox, id: string, r: Recorded): Response {
    if (!(r.headers.get('Content-Type') ?? '').toLowerCase().startsWith('application/json')) this.violate('PATCH without Content-Type application/json');
    let body: unknown;
    try {
      body = JSON.parse(text(r.bytes));
    } catch {
      return this.err(400, 'ErrorInvalidRequest', 'Invalid JSON.');
    }
    if (body === null || typeof body !== 'object' || Array.isArray(body)) return this.err(400, 'ErrorInvalidRequest', 'The request is malformed.');
    const o = body as Record<string, unknown>;
    const allowed = Object.keys(o).every((k) => k === 'isRead' || k === 'flag');
    const flag = o.flag as Record<string, unknown> | undefined;
    const flagOk = flag === undefined || (typeof flag === 'object' && flag !== null && Object.keys(flag).length === 1 && ['notFlagged', 'complete', 'flagged'].includes(String(flag.flagStatus)));
    if (!allowed || Object.keys(o).length === 0 || !flagOk || (o.isRead !== undefined && typeof o.isRead !== 'boolean')) {
      this.violate(`a PATCH body outside {isRead?, flag?: {flagStatus}}: ${text(r.bytes).slice(0, 80)}`);
      return this.err(400, 'ErrorInvalidRequest', 'The request is malformed.');
    }
    const m = box.message(id);
    if (m === null) return this.err(404, 'ErrorItemNotFound', 'The specified object was not found in the store.');
    if (typeof o.isRead === 'boolean') m.read = o.isRead;
    if (flag !== undefined) m.flag = flag.flagStatus as GraphMessage['flag'];
    return json(200, this.messageJson(box, m, null, false));
  }

  private send(box: GraphMailbox, id: string, r: Recorded): Response {
    if (r.bytes.byteLength > 0) this.violate(`a send with a body (${r.bytes.byteLength} bytes; /send takes none)`);
    const m = box.message(id);
    const drafts = box.folderByWk('drafts');
    if (m === null || !m.draft || drafts === null || m.folder !== drafts.id) return this.err(404, 'ErrorItemNotFound', 'The specified object was not found in the store.');
    const p = parseMime(m.raw);
    const from = addressesOf(headerOf(p, 'From'))[0] ?? '';
    if (from.toLowerCase() !== box.identity.address.toLowerCase()) {
      this.violate(`a draft sent from ${from}, not the mailbox's ${box.identity.address}`);
      return this.err(403, 'ErrorSendAsDenied', 'The user account which was used to submit this request does not have the right to send mail on behalf of the specified sending account.');
    }
    const to = addressesOf(headerOf(p, 'To'));
    const cc = addressesOf(headerOf(p, 'Cc'));
    const bcc = addressesOf(headerOf(p, 'Bcc'));
    if (to.length + cc.length + bcc.length === 0) return this.err(400, 'ErrorMissingRecipients', 'Message has no recipients.');
    const sentFolder = box.folderByWk('sentitems');
    if (sentFolder === null) return this.err(500, 'ErrorInternalServerError', 'No Sent Items.');
    const immutable = r.headers.get('Prefer') === 'IdType="ImmutableId"';
    box.messages.delete(id);
    const next = immutable ? id : box.newId();
    box.messages.set(next, { ...m, id: next, folder: sentFolder.id, draft: false, read: true });
    box.sent.push({ id: next, raw: m.raw, to, cc, bcc, at: new Date().toISOString(), delivered: withoutBcc(m.raw) });
    return new Response(null, { status: 202 });
  }
}

/** A MIME message with its Bcc header field (and its folded continuation lines) removed: what a recipient receives. */
export function withoutBcc(raw: string): string {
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

function dec(s: string | undefined): string {
  try {
    return decodeURIComponent(s ?? '');
  } catch {
    return s ?? '';
  }
}
