// FakeDav (DESIGN §10.1): an in-memory CalDAV/CardDAV server behind a fake `fetch`. Inject it with
// `createEgress(env, cfg, { fetch: dav.fetch })` so the real egress pin, header allowlist and redirect checks still run.
//
// Supports: PROPFIND (Depth 0/1, named props or allprop), REPORT (calendar-query, calendar-multiget,
// addressbook-multiget, addressbook-query, sync-collection), GET, PUT (If-Match / If-None-Match: *), DELETE (If-Match),
// strong ETags (opt-in `etagStyle` shows them weak where iCloud does), getctag/sync-token per collection, Basic auth checking, injected faults (status codes, network
// errors before or after the write is applied), redirects, and custom per-route handlers / fixture bodies.
// Routing ignores the host (both p42-caldav and caldav share one path space); the host is recorded in `requests`.
// S5a, `layout` (additive; default 'icloud', unchanged): 'nextcloud' and 'radicale' are the path shapes of two other servers
// (FakeDav.generic): their principal, homes and address book, `/.well-known/caldav|carddav` answering a redirect to the DAV
// root, home sets as plain paths and {DAV:}owner on every collection.
import { escapeXml, childNamed, childrenNamed, NS, parseXml, type XmlNode } from '../../src/protocols/dav/xml';

export const FAKE_DSID = '123';

export interface FakeDavRequest {
  method: string; url: URL; host: string; path: string; depth: string | null; headers: Headers; body: string;
}
export type FakeDavHandler = (req: FakeDavRequest, dav: FakeDav) => Response | null | Promise<Response | null>;

export interface InjectRule {
  method?: string; path?: string | RegExp; host?: string;
  /** How many matching requests this rule applies to (default 1; Infinity for always). */
  times?: number;
  /** Reply with this status (and optional headers/body) without touching state. */
  status?: number; headers?: Record<string, string>; body?: string;
  /** 'before': throw a network error without applying the request; 'after': apply it, then throw (response lost). */
  network?: 'before' | 'after';
  /** Only the request at this position (1-based, counting every request this fake received, redirect hops and retries
   *  included) can match; absent (default): any position, as before. */
  at?: number;
}

export interface CollectionOptions {
  displayname?: string;
  /** Extra resourcetype children as Clark names, e.g. '{http://calendarserver.org/ns/}shared-owner'. */
  resourcetype?: string[];
  readOnly?: boolean;
  /** Calendars: supported components (default ['VEVENT']); null = property absent. */
  components?: string[] | null;
  color?: string; order?: number;
  /** Raw props: Clark name → inner XML (already escaped) or null for a 404 propstat. Overrides the built-ins. */
  props?: Record<string, string | null>;
}

export interface CalendarOptions extends CollectionOptions {
  /** Convenience sharing props (§9.4). */
  sharing?: {
    sharedOwner?: boolean; shared?: boolean; inviteUsers?: string[]; publishUrl?: string; prePublishUrl?: string;
    sharedUrl?: string; source?: string;
  };
}

type NodeKind = 'root' | 'principal' | 'home' | 'calendar' | 'addressbook' | 'collection';
interface DavNodeState {
  path: string; kind: NodeKind; opts: CollectionOptions; seq: number; changes: { seq: number; path: string }[];
}
interface DavResource { path: string; body: string; etag: string; contentType: string }

const PREFIXES: Readonly<Record<string, string>> = { [NS.DAV]: 'd', [NS.CALDAV]: 'c', [NS.CARDDAV]: 'card', [NS.CS]: 'cs', [NS.ICAL]: 'ic' };
const ROOT_DECLS = Object.entries(PREFIXES).map(([ns, p]) => ` xmlns:${p}="${escapeXml(ns)}"`).join('');
const D = (l: string): string => `{${NS.DAV}}${l}`;
const C = (l: string): string => `{${NS.CALDAV}}${l}`;
const CARD = (l: string): string => `{${NS.CARDDAV}}${l}`;
const CS = (l: string): string => `{${NS.CS}}${l}`;
const IC = (l: string): string => `{${NS.ICAL}}${l}`;

function splitClark(name: string): [string, string] {
  const m = /^\{([^}]*)\}(.+)$/.exec(name);
  return m === null ? ['', name] : [m[1]!, m[2]!];
}

/** `<p:local>inner</p:local>` for a Clark name, declaring an unknown namespace inline. */
export function xmlElement(name: string, inner = ''): string {
  const [ns, local] = splitClark(name);
  const p = PREFIXES[ns];
  const open = p !== undefined ? `${p}:${local}` : ns === '' ? local : `x:${local} xmlns:x="${escapeXml(ns)}"`;
  const close = p !== undefined ? `${p}:${local}` : ns === '' ? local : `x:${local}`;
  return inner === '' ? `<${open}/>` : `<${open}>${inner}</${close}>`;
}

const STATUS_TEXT: Record<number, string> = { 200: 'OK', 403: 'Forbidden', 404: 'Not Found' };
const statusLine = (n: number): string => `HTTP/1.1 ${n} ${STATUS_TEXT[n] ?? 'Status'}`;
const hrefXml = (href: string): string => `<d:href>${escapeXml(href)}</d:href>`;

function parentOf(path: string): string {
  const trimmed = path.endsWith('/') ? path.slice(0, -1) : path;
  const i = trimmed.lastIndexOf('/');
  return i <= 0 ? '/' : trimmed.slice(0, i + 1);
}

/** The path shapes this fake can have. */
export type FakeDavLayout = 'icloud' | 'nextcloud' | 'radicale';

export interface FakeDavOptions {
  /** S5a: the server's path shapes; default 'icloud'. */
  layout?: FakeDavLayout;
  /** Expected Basic credentials; when set, any other Authorization → 401. */
  user?: string; password?: string;
  dsid?: string;
  calHost?: string; cardHost?: string;
  /** PUT responses carry no ETag header (exercises the PROPFIND fallback). */
  omitPutEtag?: boolean;
  /** How stored (always strong) tags are shown; default 'strong' (see FakeEtagStyle). */
  etagStyle?: FakeEtagStyle;
}

/**
 * How the fake shows its tags (D4c-0a). Stored tags are always strong `"eN"`; only what is shown changes.
 *  - 'strong' (default): every tag as stored.
 *  - 'weak-get': only the GET `ETag` header is weak (`W/"eN"`), the live iCloud observation.
 *  - 'weak-all': the GET header, the PUT response header and the getetag prop are weak; the server still holds the
 *    strong tag, so `If-Match: "eN"` succeeds.
 *  - 'weak-only': as 'weak-all', but no strong validator exists: any If-Match other than `*` gets 412.
 */
export type FakeEtagStyle = 'strong' | 'weak-get' | 'weak-all' | 'weak-only';

export class FakeDav {
  readonly requests: FakeDavRequest[] = [];
  readonly nodes = new Map<string, DavNodeState>();
  readonly resources = new Map<string, DavResource>();
  readonly dsid: string;
  readonly layout: FakeDavLayout;
  readonly calHost: string;
  readonly cardHost: string;
  omitPutEtag: boolean;
  /** Public and mutable (like omitPutEtag) so a bed built elsewhere can switch it. */
  etagStyle: FakeEtagStyle;
  authFailure = false;
  private readonly opts: FakeDavOptions;
  private readonly injects: InjectRule[] = [];
  private readonly redirects: { host?: string; path: string; to: string; status: number; times: number }[] = [];
  private readonly routes: { method: string; path: string | RegExp; handler: FakeDavHandler }[] = [];
  private etagSeq = 0;
  private globalSeq = 0;

  constructor(opts: FakeDavOptions = {}) {
    this.opts = opts;
    this.dsid = opts.dsid ?? FAKE_DSID;
    this.layout = opts.layout ?? 'icloud';
    this.calHost = opts.calHost ?? (this.layout === 'icloud' ? 'p42-caldav.icloud.com' : 'dav.example.net');
    this.cardHost = opts.cardHost ?? (this.layout === 'icloud' ? 'p42-contacts.icloud.com' : 'dav.example.net');
    this.omitPutEtag = opts.omitPutEtag === true;
    this.etagStyle = opts.etagStyle ?? 'strong';
    this.nodes.set('/', { path: '/', kind: 'root', opts: {}, seq: 0, changes: [] });
  }

  /**
   * The iCloud layout: principal `/<dsid>/principal/`; calendar home `https://p42-caldav.icloud.com:443/<dsid>/calendars/`;
   * CardDAV home `https://p42-contacts.icloud.com:443/<dsid>/carddavhome/` with the address book `…/carddavhome/card/`.
   * No calendars are created (use addCalendar).
   */
  static icloud(opts: FakeDavOptions = {}): FakeDav {
    const dav = new FakeDav(opts);
    dav.nodes.set(dav.principalPath, { path: dav.principalPath, kind: 'principal', opts: {}, seq: 0, changes: [] });
    dav.addCollection(dav.calendarHomePath, { displayname: 'calendars' }, 'home');
    dav.addCollection(dav.cardHomePath, { displayname: 'carddavhome' }, 'home');
    dav.addCollection(dav.addressBookPath, { displayname: 'card' }, 'addressbook');
    return dav;
  }

  /**
   * A server of another layout (S5a), with its principal, both homes and one address book (no calendars: addCalendar under
   * `calendarHomePath`). 'radicale': principal and both homes are `/owner/`. 'nextcloud': under `/remote.php/dav/`.
   */
  static generic(layout: 'nextcloud' | 'radicale', opts: FakeDavOptions = {}): FakeDav {
    const dav = new FakeDav({ ...opts, layout });
    const principal: DavNodeState = { path: dav.principalPath, kind: 'principal', opts: {}, seq: 0, changes: [] };
    dav.nodes.set(dav.principalPath, principal);
    if (dav.davRootPath !== '/') dav.addCollection(dav.davRootPath, {}, 'root');
    if (dav.calendarHomePath !== dav.principalPath) dav.addCollection(dav.calendarHomePath, { displayname: 'calendars' }, 'home');
    if (dav.cardHomePath !== dav.principalPath) dav.addCollection(dav.cardHomePath, { displayname: 'addressbooks' }, 'home');
    dav.addCollection(dav.addressBookPath, { displayname: 'Contacts' }, 'addressbook');
    dav.redirect({ path: '/.well-known/caldav', to: `https://${dav.calHost}${dav.davRootPath}`, status: 301 });
    dav.redirect({ path: '/.well-known/carddav', to: `https://${dav.cardHost}${dav.davRootPath}`, status: 301 });
    return dav;
  }

  /** The DAV root: where `.well-known` redirects to. */
  get davRootPath(): string { return this.layout === 'nextcloud' ? '/remote.php/dav/' : '/'; }
  get principalPath(): string {
    if (this.layout === 'nextcloud') return '/remote.php/dav/principals/users/owner/';
    return this.layout === 'radicale' ? '/owner/' : `/${this.dsid}/principal/`;
  }
  get calendarHomePath(): string {
    if (this.layout === 'nextcloud') return '/remote.php/dav/calendars/owner/';
    return this.layout === 'radicale' ? '/owner/' : `/${this.dsid}/calendars/`;
  }
  get cardHomePath(): string {
    if (this.layout === 'nextcloud') return '/remote.php/dav/addressbooks/users/owner/';
    return this.layout === 'radicale' ? '/owner/' : `/${this.dsid}/carddavhome/`;
  }
  get addressBookPath(): string { return `${this.cardHomePath}${this.layout === 'icloud' ? 'card' : 'contacts'}/`; }
  /** Origins as discovery reports them (default port removed). */
  get calOrigin(): string { return `https://${this.calHost}`; }
  get cardOrigin(): string { return `https://${this.cardHost}`; }

  // ----- seeding -----

  addCollection(path: string, opts: CollectionOptions = {}, kind: NodeKind = 'collection'): void {
    if (!path.endsWith('/')) throw new Error('FakeDav: collection paths end with /');
    this.nodes.set(path, { path, kind, opts, seq: 0, changes: [] });
  }

  addCalendar(path: string, opts: CalendarOptions = {}): void {
    const props: Record<string, string | null> = { ...(opts.props ?? {}) };
    const rt = [...(opts.resourcetype ?? [])];
    const sh = opts.sharing;
    if (sh !== undefined) {
      if (sh.sharedOwner) rt.push(CS('shared-owner'));
      if (sh.shared) rt.push(CS('shared'));
      if (sh.inviteUsers !== undefined) {
        props[CS('invite')] = sh.inviteUsers.map((u) => `<cs:user>${hrefXml(`mailto:${u}`)}<cs:invite-accepted/><cs:access><cs:read-write/></cs:access></cs:user>`).join('');
      }
      if (sh.publishUrl !== undefined) props[CS('publish-url')] = hrefXml(sh.publishUrl);
      if (sh.prePublishUrl !== undefined) props[CS('pre-publish-url')] = hrefXml(sh.prePublishUrl);
      if (sh.sharedUrl !== undefined) props[CS('shared-url')] = hrefXml(sh.sharedUrl);
      if (sh.source !== undefined) props[CS('source')] = hrefXml(sh.source);
    }
    this.addCollection(path, { ...opts, resourcetype: rt, props }, 'calendar');
  }

  /** Creates or replaces a resource directly (no preconditions); returns its new ETag. */
  putResource(path: string, body: string, contentType?: string): string {
    const etag = this.newEtag();
    const ct = contentType ?? (path.endsWith('.vcf') ? 'text/vcard; charset=utf-8' : 'text/calendar; charset=utf-8');
    this.resources.set(path, { path, body, etag, contentType: ct });
    this.noteChange(path);
    return etag;
  }

  getResource(path: string): DavResource | undefined {
    return this.resources.get(path);
  }

  deleteResource(path: string): boolean {
    const had = this.resources.delete(path);
    if (had) this.noteChange(path);
    return had;
  }

  /** Current sync token of a collection. */
  syncToken(collectionPath: string): string {
    return `https://fake.icloud.test/sync/${this.nodes.get(collectionPath)?.seq ?? 0}`;
  }

  // ----- behaviour hooks -----

  inject(rule: InjectRule): void {
    this.injects.push({ ...rule, times: rule.times ?? 1 });
  }

  /** Redirects requests for `path` (optionally only on `host`) to the absolute URL `to`. */
  redirect(r: { host?: string; path: string; to: string; status?: 301 | 302 | 307 | 308; times?: number }): void {
    this.redirects.push({ ...r, status: r.status ?? 301, times: r.times ?? Infinity });
  }

  /** A handler consulted before the built-in behaviour; returning null falls through. */
  route(method: string, path: string | RegExp, handler: FakeDavHandler): void {
    this.routes.push({ method: method.toUpperCase(), path, handler });
  }

  /** Serves a fixed body for (method, path[, depth]). */
  fixture(method: string, path: string, body: string, o: { depth?: '0' | '1'; status?: number; headers?: Record<string, string> } = {}): void {
    this.route(method, path, (req) => {
      if (o.depth !== undefined && req.depth !== o.depth) return null;
      return new Response(body, { status: o.status ?? 207, headers: { 'Content-Type': 'application/xml; charset=utf-8', ...(o.headers ?? {}) } });
    });
  }

  /** Requests matching a method (and optionally a path). */
  requestsFor(method: string, path?: string): FakeDavRequest[] {
    return this.requests.filter((r) => r.method === method && (path === undefined || r.path === path));
  }

  // ----- fetch -----

  readonly fetch: typeof fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const req = input instanceof Request ? input : null;
    const url = new URL(req !== null ? req.url : input instanceof URL ? input.href : String(input));
    const method = (init?.method ?? req?.method ?? 'GET').toUpperCase();
    const headers = new Headers(init?.headers ?? req?.headers ?? undefined);
    const rawBody = init?.body ?? null;
    const body = typeof rawBody === 'string' ? rawBody : rawBody === null ? (req !== null ? await req.text() : '') : await new Response(rawBody).text();
    const r: FakeDavRequest = { method, url, host: url.hostname, path: url.pathname, depth: headers.get('depth'), headers, body };
    this.requests.push(r);

    const rule = this.takeInject(r);
    if (rule !== null) {
      if (rule.network === 'before') throw new TypeError('FakeDav: injected network error');
      if (rule.network === 'after') {
        await this.dispatch(r);
        throw new TypeError('FakeDav: injected network error after apply');
      }
      return new Response(rule.body ?? null, { status: rule.status ?? 503, headers: rule.headers ?? {} });
    }
    const redir = this.redirects.find((x) => x.times > 0 && x.path === r.path && (x.host === undefined || x.host === r.host));
    if (redir !== undefined) {
      redir.times--;
      return new Response(null, { status: redir.status, headers: { Location: redir.to } });
    }
    if (!this.authorized(headers)) return new Response('unauthorized', { status: 401, headers: { 'WWW-Authenticate': 'Basic realm="fake"' } });
    return this.dispatch(r);
  };

  private takeInject(r: FakeDavRequest): InjectRule | null {
    for (const rule of this.injects) {
      if ((rule.times ?? 0) <= 0) continue;
      if (rule.at !== undefined && rule.at !== this.requests.length) continue;
      if (rule.method !== undefined && rule.method.toUpperCase() !== r.method) continue;
      if (rule.host !== undefined && rule.host !== r.host) continue;
      if (rule.path !== undefined && !(typeof rule.path === 'string' ? rule.path === r.path : rule.path.test(r.path))) continue;
      rule.times = (rule.times ?? 1) - 1;
      return rule;
    }
    return null;
  }

  private authorized(h: Headers): boolean {
    if (this.authFailure) return false;
    if (this.opts.user === undefined || this.opts.password === undefined) return true;
    const bytes = new TextEncoder().encode(`${this.opts.user}:${this.opts.password}`);
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return h.get('authorization') === `Basic ${btoa(bin)}`;
  }

  private async dispatch(r: FakeDavRequest): Promise<Response> {
    for (const route of this.routes) {
      if (route.method !== r.method) continue;
      if (typeof route.path === 'string' ? route.path !== r.path : !route.path.test(r.path)) continue;
      const res = await route.handler(r, this);
      if (res !== null) return res;
    }
    switch (r.method) {
      case 'PROPFIND': return this.propfind(r);
      case 'REPORT': return this.report(r);
      case 'GET': return this.get(r);
      case 'PUT': return this.put(r);
      case 'DELETE': return this.delete(r);
      default: return new Response(null, { status: 405 });
    }
  }

  // ----- state helpers -----

  private newEtag(): string {
    return `"e${++this.etagSeq}"`;
  }

  /** The stored tag as `etagStyle` shows it at `where` (identity under the default 'strong'). */
  private shownEtag(tag: string, where: 'get' | 'put' | 'prop'): string {
    const s = this.etagStyle;
    const weak = s === 'weak-all' || s === 'weak-only' || (s === 'weak-get' && where === 'get');
    return weak ? `W/${tag}` : tag;
  }

  /** 'weak-only' has no strong validator, so every If-Match except `*` fails (RFC 9110 strong comparison). */
  private noStrongMatch(ifMatch: string): boolean {
    return this.etagStyle === 'weak-only' && ifMatch.trim() !== '*';
  }

  private noteChange(path: string): void {
    const parent = this.nodes.get(parentOf(path));
    if (parent === undefined) return;
    parent.seq = ++this.globalSeq;
    parent.changes.push({ seq: parent.seq, path });
  }

  private children(path: string): string[] {
    const out: string[] = [];
    for (const p of this.nodes.keys()) if (p !== path && p.startsWith(path) && parentOf(p) === path) out.push(p);
    for (const p of this.resources.keys()) if (parentOf(p) === path) out.push(p);
    return out.sort();
  }

  // ----- properties -----

  private requestedProps(body: string): { names: string[] | 'all' } {
    if (body.trim() === '') return { names: 'all' };
    const root = parseXml(body);
    if (childNamed(root, D('allprop')) !== null) return { names: 'all' };
    const prop = childNamed(root, D('prop'));
    return { names: prop === null ? 'all' : prop.children.map((c) => c.name) };
  }

  private builtinProps(path: string): Record<string, string | null> {
    const res = this.resources.get(path);
    if (res !== undefined) {
      const data = escapeXml(res.body);
      return {
        [D('getetag')]: escapeXml(this.shownEtag(res.etag, 'prop')),
        [D('getcontenttype')]: escapeXml(res.contentType),
        [D('resourcetype')]: '',
        [C('calendar-data')]: path.endsWith('.ics') ? data : null,
        [CARD('address-data')]: path.endsWith('.vcf') ? data : null,
      };
    }
    const node = this.nodes.get(path);
    if (node === undefined) return {};
    const o = node.opts;
    const principal = hrefXml(this.principalPath);
    const out: Record<string, string | null> = { [D('current-user-principal')]: principal };
    if (node.kind === 'principal') {
      out[D('resourcetype')] = '<d:principal/>';
      out[C('calendar-home-set')] = hrefXml(this.layout === 'icloud' ? `https://${this.calHost}:443${this.calendarHomePath}` : this.calendarHomePath);
      out[CARD('addressbook-home-set')] = hrefXml(this.layout === 'icloud' ? `https://${this.cardHost}:443${this.cardHomePath}` : this.cardHomePath);
      out[D('displayname')] = 'owner';
      return out;
    }
    if (node.kind === 'root') {
      out[D('resourcetype')] = '<d:collection/>';
      return out;
    }
    const rt = ['<d:collection/>'];
    if (node.kind === 'calendar') rt.push('<c:calendar/>');
    if (node.kind === 'addressbook') rt.push('<card:addressbook/>');
    for (const extra of o.resourcetype ?? []) rt.push(xmlElement(extra));
    out[D('resourcetype')] = rt.join('');
    out[D('displayname')] = o.displayname === undefined ? null : escapeXml(o.displayname);
    out[CS('getctag')] = escapeXml(`"ctag-${node.seq}"`);
    out[D('sync-token')] = escapeXml(this.syncToken(path));
    const priv = o.readOnly === true
      ? ['read', 'read-current-user-privilege-set']
      : ['read', 'read-current-user-privilege-set', 'write', 'write-content', 'write-properties', 'bind', 'unbind'];
    out[D('current-user-privilege-set')] = priv.map((p) => `<d:privilege><d:${p}/></d:privilege>`).join('');
    if (node.kind === 'calendar') {
      const comps = o.components === undefined ? ['VEVENT'] : o.components;
      out[C('supported-calendar-component-set')] = comps === null ? null : comps.map((c) => `<c:comp name="${escapeXml(c)}"/>`).join('');
      out[IC('calendar-color')] = o.color === undefined ? null : escapeXml(o.color);
      out[IC('calendar-order')] = o.order === undefined ? null : String(o.order);
    }
    // S5a: another layout says who owns a collection (a shared one says another principal through `props`).
    if (this.layout !== 'icloud') out[D('owner')] = principal;
    for (const [k, v] of Object.entries(o.props ?? {})) out[k] = v;
    return out;
  }

  /** One <d:response> for `path` with the requested props split into 200 and 404 propstats. */
  private responseXml(path: string, names: string[] | 'all', hrefOverride?: string): string {
    const props = this.builtinProps(path);
    const list = names === 'all' ? Object.keys(props).filter((k) => props[k] !== null) : names;
    const ok: string[] = [];
    const missing: string[] = [];
    for (const n of list) {
      const v = props[n];
      if (v === undefined || v === null) missing.push(xmlElement(n));
      else ok.push(xmlElement(n, v));
    }
    let out = `<d:response>${hrefXml(hrefOverride ?? path)}`;
    if (ok.length > 0) out += `<d:propstat><d:prop>${ok.join('')}</d:prop><d:status>${statusLine(200)}</d:status></d:propstat>`;
    if (missing.length > 0) out += `<d:propstat><d:prop>${missing.join('')}</d:prop><d:status>${statusLine(404)}</d:status></d:propstat>`;
    if (ok.length === 0 && missing.length === 0) out += `<d:propstat><d:prop/><d:status>${statusLine(200)}</d:status></d:propstat>`;
    return `${out}</d:response>`;
  }

  private multistatus(responses: string[], extra = ''): Response {
    const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<d:multistatus${ROOT_DECLS}>${responses.join('')}${extra}</d:multistatus>`;
    return new Response(xml, { status: 207, headers: { 'Content-Type': 'application/xml; charset=utf-8' } });
  }

  private exists(path: string): boolean {
    return this.nodes.has(path) || this.resources.has(path);
  }

  // ----- methods -----

  private propfind(r: FakeDavRequest): Response {
    if (!this.exists(r.path)) return new Response(null, { status: 404 });
    if (r.depth !== '0' && r.depth !== '1') return new Response('finite depth required', { status: 403 });
    let names: string[] | 'all';
    try {
      names = this.requestedProps(r.body).names;
    } catch {
      return new Response('bad xml', { status: 400 });
    }
    const paths = [r.path, ...(r.depth === '1' && this.nodes.has(r.path) ? this.children(r.path) : [])];
    return this.multistatus(paths.map((p) => this.responseXml(p, names)));
  }

  private report(r: FakeDavRequest): Response {
    let root: XmlNode;
    try {
      root = parseXml(r.body);
    } catch {
      return new Response('bad xml', { status: 400 });
    }
    const node = this.nodes.get(r.path);
    const prop = childNamed(root, D('prop'));
    const names = prop === null ? 'all' : prop.children.map((c) => c.name);
    switch (root.name) {
      case C('calendar-query'):
      case CARD('addressbook-query'): {
        if (node === undefined) return new Response(null, { status: 404 });
        const ext = root.name === C('calendar-query') ? '.ics' : '.vcf';
        const members = this.children(r.path).filter((p) => p.endsWith(ext) && this.resources.has(p));
        return this.multistatus(members.map((p) => this.responseXml(p, names)));
      }
      case C('calendar-multiget'):
      case CARD('addressbook-multiget'): {
        if (node === undefined) return new Response(null, { status: 404 });
        const out = childrenNamed(root, D('href')).map((h) => {
          const href = h.text.trim();
          const path = href.startsWith('/') ? href : new URL(href).pathname;
          return this.resources.has(path)
            ? this.responseXml(path, names, href)
            : `<d:response>${hrefXml(href)}<d:status>${statusLine(404)}</d:status></d:response>`;
        });
        return this.multistatus(out);
      }
      case D('sync-collection'): {
        if (node === undefined) return new Response(null, { status: 404 });
        const tokenNode = childNamed(root, D('sync-token'));
        const token = tokenNode === null ? '' : tokenNode.text.trim();
        const current = this.syncToken(r.path);
        let since: number;
        if (token === '') since = -1;
        else {
          const m = /^https:\/\/fake\.icloud\.test\/sync\/(\d+)$/.exec(token);
          since = m === null ? NaN : Number(m[1]);
          if (!Number.isFinite(since) || since > node.seq) {
            return new Response(`<?xml version="1.0"?><d:error xmlns:d="DAV:"><d:valid-sync-token/></d:error>`, { status: 403, headers: { 'Content-Type': 'application/xml' } });
          }
        }
        let paths: string[];
        if (since < 0) paths = this.children(r.path).filter((p) => this.resources.has(p));
        else paths = [...new Set(node.changes.filter((c) => c.seq > since).map((c) => c.path))].sort();
        const out = paths.map((p) => this.resources.has(p)
          ? this.responseXml(p, names)
          : `<d:response>${hrefXml(p)}<d:status>${statusLine(404)}</d:status></d:response>`);
        return this.multistatus(out, `<d:sync-token>${escapeXml(current)}</d:sync-token>`);
      }
      default:
        return new Response('unsupported report', { status: 403 });
    }
  }

  private get(r: FakeDavRequest): Response {
    const res = this.resources.get(r.path);
    if (res === undefined) return new Response(null, { status: this.nodes.has(r.path) ? 405 : 404 });
    return new Response(res.body, { status: 200, headers: { ETag: this.shownEtag(res.etag, 'get'), 'Content-Type': res.contentType } });
  }

  private put(r: FakeDavRequest): Response {
    if (r.path.endsWith('/')) return new Response(null, { status: 405 });
    const parent = this.nodes.get(parentOf(r.path));
    if (parent === undefined) return new Response(null, { status: 409 });
    if (parent.opts.readOnly === true || parent.kind === 'principal' || parent.kind === 'root') return new Response(null, { status: 403 });
    const existing = this.resources.get(r.path);
    const ifNoneMatch = r.headers.get('if-none-match');
    const ifMatch = r.headers.get('if-match');
    if (ifNoneMatch !== null && ifNoneMatch.trim() === '*' && existing !== undefined) return new Response(null, { status: 412 });
    if (ifMatch !== null && (existing === undefined || (ifMatch.trim() !== '*' && ifMatch.trim() !== existing.etag) || this.noStrongMatch(ifMatch))) {
      return new Response(null, { status: 412 });
    }
    const etag = this.putResource(r.path, r.body, r.headers.get('content-type') ?? undefined);
    const headers: Record<string, string> = this.omitPutEtag ? {} : { ETag: this.shownEtag(etag, 'put') };
    return new Response(null, { status: existing === undefined ? 201 : 204, headers });
  }

  private delete(r: FakeDavRequest): Response {
    if (this.nodes.has(r.path)) return new Response(null, { status: 403 });
    const existing = this.resources.get(r.path);
    if (existing === undefined) return new Response(null, { status: 404 });
    const ifMatch = r.headers.get('if-match');
    if (ifMatch !== null && ((ifMatch.trim() !== '*' && ifMatch.trim() !== existing.etag) || this.noStrongMatch(ifMatch))) return new Response(null, { status: 412 });
    this.deleteResource(r.path);
    return new Response(null, { status: 204 });
  }
}
