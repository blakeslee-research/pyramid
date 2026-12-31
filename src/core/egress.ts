// Egress — the ONLY module that imports 'cloudflare:sockets' or calls fetch() for upstream traffic (DESIGN §6.5, SEC-23).
// iCloud's targets are hard-coded; an account at another provider names servers the owner saved, and they are checked here
// again before any socket or request. No env var can change either. `impl` (tests only) replaces just the final I/O call;
// every validation below always runs.
import { connect as socketConnect } from 'cloudflare:sockets';
import { normalizeAddress } from './address';
import type { Config } from './config';
import { htmlToSafeFullText, sanitizeBodyText } from './content';
import type { Env } from './env';
import { BridgeError } from './errors';
import { withRetry } from './retry';
import { checkProviderHost, checkWebHost, webHeaderNameProblem } from './owner-host';
import { davHostAllowed, tcpTargetOf, type PasswordOwner } from './provider-endpoints';
import { accountBasic, appClientSecret, basicAuthorization, webToolKey } from './secrets';
import type { ByteTransport } from './transport';
import type { WebAuth, WebMethod } from '../settings/web-doc';

export type TcpService = 'imap' | 'smtp';

export const TCP_TARGETS: {
  readonly imap: { readonly hostname: 'imap.mail.me.com'; readonly port: 993; readonly secureTransport: 'on' };
  readonly smtp: { readonly hostname: 'smtp.mail.me.com'; readonly port: 587; readonly secureTransport: 'starttls' };
} = Object.freeze({
  imap: Object.freeze({ hostname: 'imap.mail.me.com', port: 993, secureTransport: 'on' } as const),
  smtp: Object.freeze({ hostname: 'smtp.mail.me.com', port: 587, secureTransport: 'starttls' } as const),
});

export const DAV_HOST_RE: RegExp = /^(p\d{1,3}-)?(caldav|contacts)\.icloud\.com$/;

export type DavService = 'caldav' | 'carddav';

export const DAV_REQUEST_HEADERS: readonly ['depth', 'if-match', 'if-none-match', 'content-type', 'prefer'] =
  Object.freeze(['depth', 'if-match', 'if-none-match', 'content-type', 'prefer'] as const);

export interface DavHttpRequest {
  service: DavService; method: 'PROPFIND' | 'REPORT' | 'GET' | 'PUT' | 'DELETE'; url: string;
  headers?: Record<string, string>; body?: string; timeoutMs: number; maxResponseBytes: number;
  /**
   * Optional (D4c-calendar; GATEWAY-CONTRACTS C§23.5): called with each redirect target, after the pin re-validated it and before
   * it is fetched (the absolute URL, fragment removed). Anything but `true` (a throw included) ends the request with
   * upstream_unavailable{redirect_rejected} and nothing is sent to that target. Absent: every valid redirect is followed,
   * as before. The connector handles pass it for write routes only (through DavClient.send).
   */
  onRedirect?: (next: string) => boolean;
  /**
   * S5a: the account the request belongs to, when it is not iCloud with the Worker secret (passwordLoginOf). ONE object
   * decides both where the request may go (davHostAllowed, for every redirect too) and which password it carries, so a
   * password never reaches a host it was not stored for. Absent (the property is then not set at all): iCloud's pinned hosts
   * and the Worker secret, exactly as before.
   */
  login?: PasswordOwner;
  /**
   * S5b: iCloud's sign-in name when the owner set it on the panel (icloudUserOf in ./config). The egress is built before the
   * settings are read, so the Config it holds knows only the config file's name. A normalized address, and only for iCloud itself:
   * without a `login`, or with the panel's iCloud login; anything else is a bare internal and nothing is sent. It never changes
   * where a request may go or which password it carries. Absent (the property is then not set at all): the config file's name.
   */
  icloudUser?: string;
}
export interface DavHttpResponse { status: number; headers: Headers; body: string; finalUrl: string }

export interface Egress {
  /**
   * An open connection to the mail server of `login` (S5a: IMAP on 993 with TLS from the start; SMTP on 465 the same, or on
   * 587 for STARTTLS), or, without `login`, to iCloud's (TCP_TARGETS), exactly as before. The caller signs in on it with the
   * password of the SAME login object and no other.
   */
  openTcp(service: TcpService, timeoutMs: number, login?: PasswordOwner): Promise<ByteTransport>;
  davFetch(req: DavHttpRequest): Promise<DavHttpResponse>;
  linkedFetch(req: LinkedHttpRequest): Promise<LinkedHttpResponse>;
}

// ---------------------------------------------------------------------------------------------
// REST mail accounts (DESIGN §14; S2). Every host is hard-coded; every API path is pinned to the signed-in user's own
// mailbox AND to the method-and-path table below, whose write and send rows need the per-call abilities the core
// computes (never the connector): so a binding that may not write cannot write, whatever its token allows. The token
// endpoints take a fixed grant form, and the client credentials of the request's panel app are attached here, after
// validation, never by the caller. Google's revocation endpoint takes the token only. Redirects are never followed.

export type LinkedTarget = 'graph' | 'gmail' | 'ms-token' | 'google-token' | 'google-revoke';

export const LINKED_HOSTS: Readonly<Record<LinkedTarget, string>> = Object.freeze({
  graph: 'graph.microsoft.com',
  gmail: 'gmail.googleapis.com',
  'ms-token': 'login.microsoftonline.com',
  'google-token': 'oauth2.googleapis.com',
  'google-revoke': 'oauth2.googleapis.com',
});

/**
 * The label of a target in error reasons (`<label>_response`): the Microsoft token target keeps its pre-S2 label
 * `m365-token`, so the recorded answers and the closed reason lists (call-context, log) stay as they were.
 */
export const LINKED_TARGET_LABELS: Readonly<Record<LinkedTarget, string>> = Object.freeze({
  graph: 'graph', gmail: 'gmail', 'ms-token': 'm365-token', 'google-token': 'google-token', 'google-revoke': 'google-revoke',
});

/** A request body's form; the content type is fixed by it (json → application/json, mime-base64 → text/plain, empty → none). */
export type LinkedBodyType = 'json' | 'mime-base64' | 'empty';

export interface LinkedHttpRequest {
  target: LinkedTarget;
  /** Path plus optional query, already percent-encoded. API targets: one row of LINKED_RULES. */
  path: string;
  timeoutMs: number; maxResponseBytes: number;
  /** API targets: the method (default GET). Token and revoke targets: POST only (absent or 'POST'). */
  method?: 'GET' | 'POST' | 'PATCH';
  /** API targets only (required): the access token. */
  bearer?: string;
  /** API POST/PATCH only (required there, refused on GET): the body, in the form its rule names. */
  body?: Uint8Array;
  bodyType?: LinkedBodyType;
  /** API targets: the per-call pin. A write row needs `write`, a send row `send`; absent = neither (reads only). */
  abilities?: { write: boolean; send: boolean };
  /** Token and revoke targets (required): the panel app whose client the request belongs to. */
  app?: { id: string; provider: 'google' | 'microsoft'; clientId: string; authority: string };
  /** Token and revoke targets only (required): the grant parameters; client_id and client_secret are added by egress. */
  form?: Readonly<Record<string, string>>;
}
export interface LinkedHttpResponse { status: number; headers: Headers; bytes: Uint8Array }

/** API path prefixes: Graph `/v1.0/me` (the signed-in user only) and Gmail `/gmail/v1/users/me/`. */
export const LINKED_API_PATH: Readonly<Record<'graph' | 'gmail', RegExp>> = Object.freeze({
  graph: /^\/v1\.0\/me(?:[/?]|$)/,
  gmail: /^\/gmail\/v1\/users\/me\//,
});

/** One row of the method-and-path table: the class says which ability it needs (read: none). */
export interface LinkedRule {
  readonly target: 'graph' | 'gmail'; readonly method: 'GET' | 'POST' | 'PATCH'; readonly path: RegExp;
  readonly cls: 'read' | 'write' | 'send'; readonly bodyType: LinkedBodyType | null;
}

/**
 * The egress outer pin for API targets (plan §3.9; the connector routes are the inner pin). Paths are matched after
 * cleanLinkedPath; write and send rows are anchored at both ends, so they take no query string. There is no PUT, no
 * DELETE, no /sendMail, no /upload/ path and no untrash.
 */
export const LINKED_RULES: readonly LinkedRule[] = Object.freeze(([
  { target: 'graph', method: 'GET', path: /^\/v1\.0\/me(?:[/?]|$)/, cls: 'read', bodyType: null },
  { target: 'graph', method: 'POST', path: /^\/v1\.0\/me\/messages$/, cls: 'write', bodyType: 'mime-base64' },
  { target: 'graph', method: 'POST', path: /^\/v1\.0\/me\/messages\/[^/?]{1,1536}\/move$/, cls: 'write', bodyType: 'json' },
  { target: 'graph', method: 'PATCH', path: /^\/v1\.0\/me\/messages\/[^/?]{1,1536}$/, cls: 'write', bodyType: 'json' },
  { target: 'graph', method: 'POST', path: /^\/v1\.0\/me\/messages\/[^/?]{1,1536}\/send$/, cls: 'send', bodyType: 'empty' },
  { target: 'gmail', method: 'GET', path: /^\/gmail\/v1\/users\/me\//, cls: 'read', bodyType: null },
  { target: 'gmail', method: 'POST', path: /^\/gmail\/v1\/users\/me\/messages\/[0-9a-f]{6,32}\/modify$/, cls: 'write', bodyType: 'json' },
  { target: 'gmail', method: 'POST', path: /^\/gmail\/v1\/users\/me\/messages\/[0-9a-f]{6,32}\/trash$/, cls: 'write', bodyType: 'empty' },
  { target: 'gmail', method: 'POST', path: /^\/gmail\/v1\/users\/me\/drafts$/, cls: 'write', bodyType: 'json' },
  { target: 'gmail', method: 'POST', path: /^\/gmail\/v1\/users\/me\/messages\/send$/, cls: 'send', bodyType: 'json' },
] satisfies LinkedRule[]).map((r): LinkedRule => Object.freeze(r)));

/** Request body caps: Graph MIME (base64) 4,000,000 bytes; JSON bodies 6 MiB (Gmail `raw`). */
export const LINKED_BODY_MAX: Readonly<Record<'mime-base64' | 'json', number>> = Object.freeze({ 'mime-base64': 4_000_000, json: 6 * 1024 * 1024 });

/** RFC 3986 path and query characters (no fragment, no space, no backslash). */
const LINKED_PATH_RE = /^\/[A-Za-z0-9\-._~%!$&'()*+,;=:@/?]{0,8190}$/;
const LINKED_BEARER_RE = /^[A-Za-z0-9\-._~+/=]{10,8192}$/;
const LINKED_FORM_KEYS: ReadonlySet<string> = new Set(['grant_type', 'code', 'redirect_uri', 'code_verifier', 'refresh_token', 'scope']);
const LINKED_GRANT_TYPES: ReadonlySet<string> = new Set(['authorization_code', 'refresh_token']);
const REVOKE_FORM_KEYS: ReadonlySet<string> = new Set(['token']);
/** A Microsoft authority in a token path (plan §3.8). */
const MS_AUTHORITY_RE = /^(common|organizations|consumers|[0-9a-f-]{36}|[a-z0-9.-]{3,253})$/;
const APP_ID_RE = /^[a-z][a-z0-9-]{1,30}$/;
const CLIENT_ID_RE = /^[!-~]{1,256}$/;
/** In a write or send path: a percent-encoded '%' (double encoding) or backslash is never a legitimate id. */
const WRITE_PATH_FORBIDDEN_RE = /%25|%5c/i;
/** Standard base64 (the Graph MIME body), padding at the end only. */
const BASE64_BODY_RE = /^[A-Za-z0-9+/]*={0,2}$/;
/** Graph: immutable ids, so a message keeps its id when it moves between folders. */
const GRAPH_PREFER = 'IdType="ImmutableId"';

/** A path segment that is a dot segment, literally or percent-encoded. */
const DOT_SEGMENT_RE = /^(?:\.|%2e){1,2}$/i;

/** An encoded separator a server may decode into a path separator: `%2F` (slash) and `%5C` (backslash), any case. */
const ENCODED_SEPARATOR_RE = /%2f|%5c/gi;

/** Whether `pathname` has a dot segment (literal or percent-encoded) or an empty segment other than a trailing one. */
function badSegments(pathname: string): boolean {
  const segs = pathname.split('/').slice(1);
  return segs.some((s, i) => DOT_SEGMENT_RE.test(s) || (s === '' && i < segs.length - 1));
}

/**
 * Allowed characters only, and a pathname without dot segments or empty segments (no `//`), both as sent AND with every
 * encoded separator (%2F, %5C, any case) read as `/` (S2 fix pass B-1): an agent-chosen id such as `x%2F..%2F..%2FmailFolders`
 * must not climb out of `/messages/{id}` at a provider that decodes it. The path SENT is unchanged; an id that merely
 * contains an encoded slash between ordinary characters (a Graph id `AAMk%2FAb%3D`) still passes.
 */
export function cleanLinkedPath(path: unknown): path is string {
  if (typeof path !== 'string' || !LINKED_PATH_RE.test(path)) return false;
  const pathname = path.split('?', 1)[0] ?? '';
  return !badSegments(pathname) && !badSegments(pathname.replace(ENCODED_SEPARATOR_RE, '/'));
}

export type ConnectFn = (addr: { hostname: string; port: number }, opts: { secureTransport: 'on' | 'starttls'; allowHalfOpen: false }) => ByteTransport;

const DAV_METHODS: ReadonlySet<string> = new Set(['PROPFIND', 'REPORT', 'GET', 'PUT', 'DELETE']);
const DAV_SERVICES: ReadonlySet<string> = new Set(['caldav', 'carddav']);
const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 307, 308]);
const MAX_REDIRECTS = 3;
const USER_AGENT = 'icloud-mcp-bridge/1';
const CONNECT_POLICY = { attempts: 3, baseMs: 250, maxMs: 2000 } as const;

/**
 * Wraps a workerd socket as a ByteTransport. STARTTLS is called WITHOUT options: the runtime then checks the certificate
 * against the host name given to connect() (workerd src/workerd/api/sockets.c++ Socket::startTls: the accepted name is the
 * connect host unless `expectedServerHostname` replaces it), which is the name we want. That option is documented as not
 * supported (Cloudflare's TCP sockets page, 2026-12-22) and workerd has a switch that makes it throw, so it is not passed.
 */
function wrapSocket(socket: Socket, canStartTls: boolean): ByteTransport {
  const t: ByteTransport = {
    readable: socket.readable as ReadableStream<Uint8Array>,
    writable: socket.writable as WritableStream<Uint8Array>,
    opened: socket.opened.then(() => undefined),
    closed: socket.closed,
    close: () => socket.close(),
  };
  if (canStartTls) {
    return { ...t, startTls: () => wrapSocket(socket.startTls(), false) };
  }
  return t;
}

const defaultConnect: ConnectFn = (addr, opts) =>
  wrapSocket(socketConnect(addr, { secureTransport: opts.secureTransport, allowHalfOpen: false }), opts.secureTransport === 'starttls');

/** Whether `login` has the shape of a PasswordOwner (it comes from the request's validated settings; anything else is a bug). */
function isLogin(login: unknown): login is PasswordOwner {
  const e = login !== null && typeof login === 'object' ? (login as { endpoints?: unknown }).endpoints : null;
  return e !== null && typeof e === 'object' && ((e as { kind?: unknown }).kind === 'standard' || (e as { kind?: unknown }).kind === 'icloud');
}

/**
 * The one socket `login`'s account may open for `service` (S5a rules R1, R2 and R4), or null. Kind 'icloud': exactly
 * TCP_TARGETS. Kind 'standard': the account's own server, its host checked again here (it was checked when it was saved), on
 * 993 or 465 with TLS from the start or on 587 for STARTTLS; no other port and no plain-text mode exists.
 */
function loginTcpTarget(login: PasswordOwner, service: TcpService, publicHostname: string):
  { hostname: string; port: number; secureTransport: 'on' | 'starttls' } | null {
  const t = isLogin(login) ? tcpTargetOf(login, service) : null;
  if (t === null) return null;
  if (login.endpoints.kind === 'icloud') {
    const fixed = TCP_TARGETS[service];
    return t.hostname === fixed.hostname && t.port === fixed.port && t.secureTransport === fixed.secureTransport ? fixed : null;
  }
  const allowed = service === 'imap' ? t.port === 993 && t.secureTransport === 'on'
    : (t.port === 465 && t.secureTransport === 'on') || (t.port === 587 && t.secureTransport === 'starttls');
  return allowed && checkProviderHost(t.hostname, publicHostname) === null ? t : null;
}

/** Whether a DAV request (or redirect) of `login`'s account may go to `host`: one of the account's own hosts for that
 *  service, checked again here; kind 'icloud': iCloud's pin as well. */
function loginDavHost(login: PasswordOwner, service: DavService, host: string, publicHostname: string): boolean {
  if (!isLogin(login) || !davHostAllowed(login, service, host)) return false;
  return login.endpoints.kind === 'icloud' ? DAV_HOST_RE.test(host) : checkProviderHost(host, publicHostname) === null;
}

/** Validates a DAV URL against the pin (iCloud's, or the login's own hosts); returns the parsed URL (fragment removed) or null. */
function validateDavUrl(raw: string, hostAllowed: (host: string) => boolean): URL | null {
  if (typeof raw !== 'string' || raw.length > 8192 || /[\u0000- \u007f]/.test(raw)) return null;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:') return null;
  if (u.port !== '' && u.port !== '443') return null;
  if (u.username !== '' || u.password !== '') return null;
  if (!hostAllowed(u.hostname)) return null;
  u.hash = '';
  return u;
}

async function readBodyCapped(res: Response, maxBytes: number): Promise<string> {
  const declared = res.headers.get('content-length');
  if (declared !== null && /^\d+$/.test(declared) && Number(declared) > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw new BridgeError('too_large', { reason: 'dav_response' });
  }
  if (res.body === null) return '';
  const reader = res.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let total = 0;
  let out = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    const chunk = value instanceof Uint8Array ? value : new Uint8Array(value as ArrayBuffer);
    total += chunk.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new BridgeError('too_large', { reason: 'dav_response' });
    }
    out += decoder.decode(chunk, { stream: true });
  }
  return out + decoder.decode();
}

/** The whole body as bytes, refusing more than `maxBytes` (declared or actual) with too_large. */
async function readBytesCapped(res: Response, maxBytes: number, reason: string): Promise<Uint8Array> {
  const declared = res.headers.get('content-length');
  if (declared !== null && /^\d+$/.test(declared) && Number(declared) > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw new BridgeError('too_large', { reason });
  }
  if (res.body === null) return new Uint8Array(0);
  const reader = res.body.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    const chunk = value instanceof Uint8Array ? value : new Uint8Array(value as ArrayBuffer);
    total += chunk.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new BridgeError('too_large', { reason });
    }
    parts.push(chunk);
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.byteLength;
  }
  return out;
}

/** Test-only replacements for the final I/O call (never passed by production code; source-scanned). */
export type EgressImpl = { connect?: ConnectFn; fetch?: typeof fetch };

// Declared under another name so the SEC-23 source-scan regex (a call with a third argument)
// only ever matches call sites, never this definition.
export const createEgress: (env: Env, cfg: Config, impl?: EgressImpl) => Egress = buildEgress;

function buildEgress(env: Env, cfg: Config, impl?: EgressImpl): Egress {
  const connectImpl: ConnectFn = impl?.connect ?? defaultConnect;
  const fetchImpl: typeof fetch = impl?.fetch ?? ((input, init) => fetch(input, init));

  /** The Basic value per login object and user name: read (and opened) once per egress, which lives for one request; a failed
   *  read is not kept. */
  const basics = new WeakMap<PasswordOwner, Map<string, Promise<string | null>>>();
  function loginBasic(login: PasswordOwner, icloudUser: string | undefined): Promise<string | null> {
    // The account's own user name; only the panel's iCloud login has none: its user name is the panel's (icloudUser, S5b) or the
    // config file's.
    const user = login.endpoints.user !== '' ? login.endpoints.user : icloudUser ?? cfg.dav?.user ?? null;
    if (user === null) throw new BridgeError('disabled');
    let per = basics.get(login);
    if (per === undefined) {
      per = new Map();
      basics.set(login, per);
    }
    const hit = per.get(user);
    if (hit !== undefined) return hit;
    const read = accountBasic(env, login, user);
    per.set(user, read);
    read.catch(() => { basics.get(login)?.delete(user); });
    return read;
  }

  async function openTcp(service: TcpService, timeoutMs: number, login?: PasswordOwner): Promise<ByteTransport> {
    if (service !== 'imap' && service !== 'smtp') throw new BridgeError('internal');
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new BridgeError('internal');
    const target = login === undefined ? TCP_TARGETS[service] : loginTcpTarget(login, service, cfg.hostname);
    if (target === null) throw new BridgeError('internal');
    const deadlineAt = Date.now() + timeoutMs;
    return withRetry(
      async () => {
        const remaining = deadlineAt - Date.now();
        if (remaining <= 0) throw new BridgeError('upstream_unavailable', { reason: 'connect_timeout' });
        let t: ByteTransport;
        try {
          t = connectImpl({ hostname: target.hostname, port: target.port }, { secureTransport: target.secureTransport, allowHalfOpen: false });
        } catch {
          throw new BridgeError('upstream_unavailable', { reason: 'connect_failed' });
        }
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          const outcome = await Promise.race([
            t.opened.then(() => 'opened' as const),
            new Promise<'timeout'>((resolve) => { timer = setTimeout(() => resolve('timeout'), remaining); }),
          ]);
          if (outcome === 'timeout') throw new BridgeError('upstream_unavailable', { reason: 'connect_timeout' });
          return t;
        } catch (e) {
          await t.close().catch(() => undefined);
          throw e instanceof BridgeError ? e : new BridgeError('upstream_unavailable', { reason: 'connect_failed' });
        } finally {
          if (timer !== undefined) clearTimeout(timer);
        }
      },
      CONNECT_POLICY,
      () => ({ retry: true }),
      deadlineAt,
    );
  }

  async function davFetch(req: DavHttpRequest): Promise<DavHttpResponse> {
    // 1. Validate everything before any credential is attached.
    if (!DAV_SERVICES.has(req.service) || !DAV_METHODS.has(req.method)) throw new BridgeError('internal');
    if (!Number.isFinite(req.timeoutMs) || req.timeoutMs <= 0 || !Number.isFinite(req.maxResponseBytes) || req.maxResponseBytes <= 0) {
      throw new BridgeError('internal');
    }
    if (req.body !== undefined && typeof req.body !== 'string') throw new BridgeError('internal');
    const login = req.login;
    const icloudUser = req.icloudUser;
    if (icloudUser !== undefined && (typeof icloudUser !== 'string' || normalizeAddress(icloudUser) !== icloudUser
      || (login !== undefined && (login.account !== 'icloud' || login.endpoints.user !== '')))) {
      throw new BridgeError('internal');
    }
    // The hosts of THIS request, for its URL and for every redirect: the login's own, or iCloud's pin without one.
    const hostAllowed = (host: string): boolean => (login === undefined ? DAV_HOST_RE.test(host) : loginDavHost(login, req.service, host, cfg.hostname));
    let url = validateDavUrl(req.url, hostAllowed);
    if (url === null) throw new BridgeError('internal');
    const headers = new Headers();
    for (const [name, value] of Object.entries(req.headers ?? {})) {
      const lower = name.toLowerCase();
      if (!(DAV_REQUEST_HEADERS as readonly string[]).includes(lower)) throw new BridgeError('internal');
      // CR/LF/NUL and every other control, and anything a header cannot carry as a byte (> U+00FF; workerd would
      // silently UTF-8-encode it, other runtimes throw a TypeError that callers would misread as a network failure).
      if (typeof value !== 'string' || /[^\t -~\u0080-ÿ]/.test(value)) throw new BridgeError('internal');
      try {
        headers.set(lower, value);
      } catch {
        throw new BridgeError('internal');
      }
    }
    // 2. Only after validation: credentials and the fixed User-Agent.
    let authorization: string | null;
    if (login === undefined) {
      const user = icloudUser ?? cfg.dav?.user;
      if (user === undefined) throw new BridgeError('disabled');
      authorization = basicAuthorization(env, user, 'APPLE_APP_PASSWORD');
      if (authorization === null) throw new BridgeError('disabled');
    } else {
      // The password of the SAME object whose hosts were just checked. Missing or unopenable: refused, never another password.
      authorization = await loginBasic(login, icloudUser);
      if (authorization === null) throw new BridgeError('disabled', { reason: 'account_password_missing' });
    }
    headers.set('Authorization', authorization);
    headers.set('User-Agent', USER_AGENT);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), req.timeoutMs);
    try {
      for (let hop = 0; ; hop++) {
        let res: Response;
        try {
          res = await fetchImpl(url.href, {
            method: req.method,
            headers,
            ...(req.body !== undefined ? { body: req.body } : {}),
            redirect: 'manual',
            signal: controller.signal,
          });
        } catch {
          throw new BridgeError('upstream_unavailable', { reason: controller.signal.aborted ? 'timeout' : 'network' });
        }
        if (REDIRECT_STATUSES.has(res.status)) {
          await res.body?.cancel().catch(() => undefined);
          if (hop >= MAX_REDIRECTS) throw new BridgeError('upstream_unavailable', { reason: 'too_many_redirects' });
          const location = res.headers.get('location');
          let next: URL | null = null;
          if (location !== null) {
            try {
              next = validateDavUrl(new URL(location, url).href, hostAllowed);
            } catch {
              next = null;
            }
          }
          if (next === null) throw new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' });
          const hook = req.onRedirect;
          if (hook !== undefined) {
            let allowed = false;
            try {
              allowed = typeof hook === 'function' && hook(next.href) === true;
            } catch {
              allowed = false;
            }
            if (!allowed) throw new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' });
          }
          url = next;
          continue;
        }
        let body: string;
        try {
          body = await readBodyCapped(res, req.maxResponseBytes);
        } catch (e) {
          if (e instanceof BridgeError) throw e;
          throw new BridgeError('upstream_unavailable', { reason: controller.signal.aborted ? 'timeout' : 'network' });
        }
        return { status: res.status, headers: res.headers, body, finalUrl: url.href };
      }
    } finally {
      clearTimeout(timer);
    }
  }

  /** The panel app of a token or revoke request, validated (shape and provider/target match); anything else → internal. */
  function linkedApp(req: LinkedHttpRequest, provider: 'google' | 'microsoft'): NonNullable<LinkedHttpRequest['app']> {
    const a = req.app;
    if (a === null || typeof a !== 'object' || a.provider !== provider || typeof a.id !== 'string' || !APP_ID_RE.test(a.id)
      || typeof a.clientId !== 'string' || !CLIENT_ID_RE.test(a.clientId) || typeof a.authority !== 'string') {
      throw new BridgeError('internal');
    }
    if (provider === 'microsoft' ? !MS_AUTHORITY_RE.test(a.authority) : a.authority !== 'google') throw new BridgeError('internal');
    return { id: a.id, provider: a.provider, clientId: a.clientId, authority: a.authority };
  }

  /** The form of a token or revoke request: only `allowed` keys, each a non-empty string of at most 8,192 characters. */
  function linkedForm(raw: unknown, allowed: ReadonlySet<string>): URLSearchParams {
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new BridgeError('internal');
    const form = new URLSearchParams();
    for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
      if (!allowed.has(k) || typeof v !== 'string' || v.length === 0 || v.length > 8192) throw new BridgeError('internal');
      form.set(k, v);
    }
    return form;
  }

  /** The API rule `req` falls under (method and path), or null. */
  function linkedRule(target: 'graph' | 'gmail', method: string, path: string): LinkedRule | null {
    for (const r of LINKED_RULES) if (r.target === target && r.method === method && r.path.test(path)) return r;
    return null;
  }

  async function linkedFetch(req: LinkedHttpRequest): Promise<LinkedHttpResponse> {
    // 1. Validate everything before any credential is attached.
    if (req === null || typeof req !== 'object' || !Object.prototype.hasOwnProperty.call(LINKED_HOSTS, req.target)) throw new BridgeError('internal');
    if (!Number.isFinite(req.timeoutMs) || req.timeoutMs <= 0 || !Number.isFinite(req.maxResponseBytes) || req.maxResponseBytes <= 0) {
      throw new BridgeError('internal');
    }
    if (!cleanLinkedPath(req.path)) throw new BridgeError('internal');
    const headers = new Headers();
    let method: 'GET' | 'POST' | 'PATCH';
    let body: string | Uint8Array<ArrayBuffer> | undefined;
    if (req.target === 'graph' || req.target === 'gmail') {
      if (req.form !== undefined || req.app !== undefined || !LINKED_API_PATH[req.target].test(req.path)) throw new BridgeError('internal');
      if (typeof req.bearer !== 'string' || !LINKED_BEARER_RE.test(req.bearer)) throw new BridgeError('internal');
      const m = req.method ?? 'GET';
      if (m !== 'GET' && m !== 'POST' && m !== 'PATCH') throw new BridgeError('internal');
      const rule = linkedRule(req.target, m, req.path);
      if (rule === null) throw new BridgeError('internal');
      if (rule.cls === 'read') {
        if (req.body !== undefined || req.bodyType !== undefined) throw new BridgeError('internal');
      } else {
        // The per-call pin: a write row needs abilities.write, a send row abilities.send (computed by the core per call).
        const ab = req.abilities;
        const allowed = ab !== null && typeof ab === 'object' && (rule.cls === 'write' ? ab.write === true : ab.send === true);
        if (!allowed) throw new BridgeError('internal', { reason: 'linked_ability' });
        if (WRITE_PATH_FORBIDDEN_RE.test(req.path) || req.bodyType !== rule.bodyType) throw new BridgeError('internal');
        const b = req.body;
        if (rule.bodyType === 'empty') {
          if (b !== undefined && !(b instanceof Uint8Array && b.byteLength === 0)) throw new BridgeError('internal');
          body = new Uint8Array(0);
        } else {
          if (!(b instanceof Uint8Array) || b.byteLength === 0) throw new BridgeError('internal');
          if (b.byteLength > LINKED_BODY_MAX[rule.bodyType === 'json' ? 'json' : 'mime-base64']) throw new BridgeError('too_large', { reason: 'linked_request' });
          if (rule.bodyType === 'mime-base64') {
            let ascii = '';
            for (let i = 0; i < b.byteLength; i += 8192) ascii += String.fromCharCode(...b.subarray(i, i + 8192));
            if (!BASE64_BODY_RE.test(ascii) || ascii.length % 4 !== 0) throw new BridgeError('internal');
          }
          const copy = new Uint8Array(b.byteLength);
          copy.set(b);
          body = copy;
          headers.set('Content-Type', rule.bodyType === 'json' ? 'application/json' : 'text/plain');
        }
      }
      method = m;
      headers.set('Authorization', `Bearer ${req.bearer}`);
      if (req.target === 'graph') headers.set('Prefer', GRAPH_PREFER);
    } else {
      if (req.bearer !== undefined || req.body !== undefined || req.bodyType !== undefined || req.abilities !== undefined) throw new BridgeError('internal');
      if (req.method !== undefined && req.method !== 'POST') throw new BridgeError('internal');
      if (req.target === 'google-revoke') {
        linkedApp(req, 'google');
        if (req.path !== '/revoke') throw new BridgeError('internal');
        const form = linkedForm(req.form, REVOKE_FORM_KEYS);
        if (form.get('token') === null) throw new BridgeError('internal');
        // No client credentials on a revocation (Google's revoke endpoint takes the token only).
        body = form.toString();
      } else {
        const provider = req.target === 'ms-token' ? 'microsoft' : 'google';
        const app = linkedApp(req, provider);
        const path = provider === 'microsoft' ? `/${app.authority}/oauth2/v2.0/token` : '/token';
        if (req.path !== path) throw new BridgeError('internal');
        const form = linkedForm(req.form, LINKED_FORM_KEYS);
        if (!LINKED_GRANT_TYPES.has(form.get('grant_type') ?? '')) throw new BridgeError('internal');
        // 2. Only after validation: the app's client credentials (client_secret_post, accepted by both providers).
        const secret = await appClientSecret(env, { id: app.id, provider: app.provider, clientId: app.clientId });
        if (secret === null) throw new BridgeError('disabled');
        form.set('client_id', app.clientId);
        form.set('client_secret', secret);
        body = form.toString();
      }
      method = 'POST';
      headers.set('Content-Type', 'application/x-www-form-urlencoded');
    }
    headers.set('User-Agent', USER_AGENT);
    const url = `https://${LINKED_HOSTS[req.target]}${req.path}`;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), req.timeoutMs);
    try {
      let res: Response;
      try {
        res = await fetchImpl(url, {
          method, headers, ...(body !== undefined ? { body } : {}), redirect: 'manual', signal: controller.signal,
        });
      } catch {
        throw new BridgeError('upstream_unavailable', { reason: controller.signal.aborted ? 'timeout' : 'network' });
      }
      // Never followed: none of these endpoints redirects a legitimate request.
      if (res.status >= 300 && res.status < 400) {
        await res.body?.cancel().catch(() => undefined);
        throw new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' });
      }
      try {
        const bytes = await readBytesCapped(res, req.maxResponseBytes, `${LINKED_TARGET_LABELS[req.target]}_response`);
        return { status: res.status, headers: res.headers, bytes };
      } catch (e) {
        if (e instanceof BridgeError) throw e;
        throw new BridgeError('upstream_unavailable', { reason: controller.signal.aborted ? 'timeout' : 'network' });
      }
    } finally {
      clearTimeout(timer);
    }
  }

  return { openTcp, davFetch, linkedFetch };
}

// ---------------------------------------------------------------------------------------------
// Web tools (S4): one HTTPS request to the host of an owner-defined tool, with that tool's stored key. A member of its own
// (AppDeps.webEgress): no connector, category or `Egress` decorator can hold it. What it enforces, whatever its caller did:
//   R1  https on port 443 at exactly the definition's host; the built URL parses to itself (no port, userinfo or fragment,
//       no segment added or removed by normalization);
//   R2/R3 the host rule and the deny list of src/core/owner-host.ts, the gateway's own name included, at send time;
//   R4  a redirect is refused, never followed, and its target is not reported;
//   R5  the five methods, a body only with POST, PUT and PATCH; R6 only allowed header names, printable values;
//   R7  the key is read (webToolKey, bound to tool id and host) and attached LAST, after everything else validated;
//   R8  the answer leaves as safe text without the key in any plain re-encoding of it, scrubbed as received AND again after the
//       conversion (which decodes entities and drops tags and invisible characters); no error carries anything of request or answer;
//   R9  `no-store`, at most 15 s in all, one attempt.
// Private and metadata addresses: a Worker cannot see what a name resolves to; Cloudflare's network refuses those targets.

/** One request of a web tool, built by src/gateway/web-tools/request.ts from the stored definition. */
export interface WebHttpRequest {
  /** The stored tool's id, host and how its key is sent. The host and the id also select the key. */
  tool: { readonly id: string; readonly host: string; readonly auth: WebAuth };
  method: WebMethod;
  /** Path plus optional query, already percent-encoded. A `query` key is added by the egress. */
  path: string;
  /** Without the key and without a content type (the egress adds both). */
  headers: Readonly<Record<string, string>>;
  /** Serialized JSON (POST, PUT, PATCH), or null. */
  body: string | null;
  /** At most WEB_TIMEOUT_MS and WEB_RESPONSE_MAX_BYTES. */
  timeoutMs: number; maxResponseBytes: number;
}

export interface WebHttpResponse {
  status: number;
  /** The media type, lower case and without parameters; null when absent or malformed. */
  contentType: string | null;
  /** The decoded answer as safe text (HTML converted, anything else as body text), not cut to the tool's `maxChars`, and
   *  scrubbed of the key before and after that conversion; '' when `bodyProblem` is set. */
  text: string;
  /** More than `maxResponseBytes` were offered: `text` is the start only. */
  cut: boolean;
  /** `type`: not a text type, so not read; `timeout` / `network`: the status arrived, the body did not. */
  bodyProblem: null | 'type' | 'timeout' | 'network';
}

/**
 * Throws BridgeError: internal for a request that breaks a rule above, disabled{web_host_refused | web_key_missing}, and
 * internal{state_unavailable} when the key cannot be read; in all these cases NOTHING was sent. upstream_unavailable{timeout |
 * network | redirect_rejected} means the request may have reached the service.
 */
export interface WebEgress { send(req: WebHttpRequest): Promise<WebHttpResponse> }

export const WEB_TIMEOUT_MS = 15_000;
export const WEB_RESPONSE_MAX_BYTES = 256 * 1024;
/** The longest path with query, and the largest body, a web tool request may have (before a query key is added). */
export const WEB_PATH_MAX_CHARS = 8_190;
export const WEB_BODY_MAX_BYTES = 128 * 1024;
/** What replaces the key where a service echoes it. */
export const WEB_KEY_REMOVED = '[key removed]';

const WEB_SEND_METHODS: ReadonlySet<string> = new Set<WebMethod>(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const WEB_SEND_BODY_METHODS: ReadonlySet<string> = new Set<WebMethod>(['POST', 'PUT', 'PATCH']);
const WEB_TOOL_ID = /^w_[a-z0-9]{10}$/;
/** Printable ASCII, the only header values a web tool sends. */
const WEB_HEADER_VALUE = /^[ -~]{0,2048}$/;
const WEB_BASIC_USER = /^[!-9;-~]{1,256}$/;
/** No control character or lone surrogate, so it can be percent-encoded. */
const WEB_QUERY_NAME = /^[^\p{Cc}\p{Cs}]{1,100}$/u;
const WEB_MEDIA_TYPE = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,99}$/;
const WEB_TEXT_TYPE = /^(?:text\/.+|application\/(?:json|xml|[^/]+\+json|[^/]+\+xml))$/;
const WEB_HTML_TYPE = /^(?:text\/html|application\/xhtml\+xml)$/;
/** A zero-width space in any spelling HTML has for it. The converter would make a space of it, which would leave a key split
 *  by one readable; it is removed before the conversion, as from every other text. */
const WEB_ZERO_WIDTH_SPACE = new RegExp(`${String.fromCodePoint(0x200b)}|&#0*8203(?![0-9]);?|&#x0*200b(?![0-9a-f]);?|&(?:ZeroWidthSpace|Negative(?:Medium|Thick|Thin|VeryThin)Space);`, 'gi');
const WEB_CHARSET =/;\s*charset\s*=\s*"?([a-z0-9_:.-]{1,40})/i;

/** Percent-encodes everything outside RFC 3986 unreserved. `s` must be well-formed. */
function webEncode(s: string): string {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

/** The URL of `path` at `host`, or null unless it parses to exactly what was written (R1). */
function webUrl(host: string, path: string): string | null {
  const raw = `https://${host}${path}`;
  try {
    const u = new URL(raw);
    const same = u.href === raw && u.protocol === 'https:' && u.hostname === host && u.port === '' && u.username === '' && u.password === '' && u.hash === ''
      && u.pathname.split('/').length === (path.split('?', 1)[0] ?? '').split('/').length;
    return same ? raw : null;
  } catch {
    return null;
  }
}

/** Whether the query of `path` has a pair called `name`, however it is encoded. */
function webQueryHas(path: string, name: string): boolean {
  const at = path.indexOf('?');
  return at >= 0 && new URLSearchParams(path.slice(at + 1)).has(name);
}

function base64OfBytes(b: Uint8Array): string {
  let bin = '';
  for (const x of b) bin += String.fromCharCode(x);
  return btoa(bin);
}

/**
 * The forms in which an echo may carry the key (R8), longest first: as sent, percent-encoded, JSON- and HTML-escaped, base64
 * (standard and url-safe, whole or inside a longer encoded text at any of the three alignments) and the Basic credentials.
 * A service that transforms it otherwise defeats this; it already has the key.
 */
function webKeyForms(key: string, username: string | null): string[] {
  const forms = new Set<string>([key, encodeURI(key), encodeURIComponent(key), webEncode(key)]);
  const json = JSON.stringify(key).slice(1, -1);
  const unicode = (s: string, chars: RegExp): string => s.replace(chars, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
  forms.add(json);
  forms.add(json.replace(/[/]/g, '\\/'));
  forms.add(unicode(json, /[<>&]/g));
  forms.add(unicode(json, /[<>&'=]/g));
  forms.add(unicode(key.replace(/\\/g, '\\\\'), /["<>&'+`]/g));
  const html = key.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  forms.add(html);
  forms.add(html.replace(/"/g, '&quot;'));
  for (const quote of ['&#39;', '&#x27;', '&#039;', '&apos;']) {
    forms.add(html.replace(/"/g, '&quot;').replace(/'/g, quote));
    forms.add(html.replace(/"/g, '&#34;').replace(/'/g, quote));
  }
  const bytes = new TextEncoder().encode(key);
  const encoded: string[] = [];
  for (const [shift, skip] of [[0, 0], [1, 2], [2, 3]] as const) {
    const padded = new Uint8Array(shift + bytes.byteLength);
    padded.set(bytes, shift);
    // Only the characters whose six bits all come from the key: what surrounds it cannot change them.
    encoded.push(base64OfBytes(padded).slice(skip, Math.floor((8 * padded.byteLength) / 6)));
  }
  encoded.push(base64OfBytes(bytes));
  if (username !== null) {
    const basic = base64OfBytes(new TextEncoder().encode(`${username}:${key}`));
    encoded.push(basic, basic.replace(/=+$/, ''));
  }
  for (const e of encoded) {
    forms.add(e);
    forms.add(e.replace(/\+/g, '-').replace(/[/]/g, '_'));
  }
  return [...forms].sort((a, b) => b.length - a.length);
}

/**
 * Removes the key from an answer. With `cut` (the text stops in the middle of the answer) a beginning of any form at the very
 * end goes too. Case is ignored: percent escapes and some echoes differ in it.
 */
function webScrubber(key: string, username: string | null): (text: string, cut: boolean) => string {
  const forms = webKeyForms(key, username);
  const any = new RegExp(forms.map((f) => f.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'gi');
  return (text, cut) => {
    const out = text.replace(any, () => WEB_KEY_REMOVED);
    if (!cut || out === '') return out;
    const last = out.slice(-1).toLowerCase();
    let drop = 0;
    for (const f of forms) {
      const low = f.toLowerCase();
      for (let n = Math.min(low.length - 1, out.length); n > drop; n -= 1) {
        if (low[n - 1] === last && out.slice(-n).toLowerCase() === low.slice(0, n)) {
          drop = n;
          break;
        }
      }
    }
    return drop === 0 ? out : out.slice(0, -drop);
  };
}

/** Reads at most `maxBytes` as text; `aborted` rejects when the time is up. Nothing is thrown: a failure is `failed`. */
async function readWebText(res: Response, maxBytes: number, charset: string, aborted: Promise<never>): Promise<{ text: string; cut: boolean; failed: boolean }> {
  if (res.body === null) return { text: '', cut: false, failed: false };
  let decoder: TextDecoder;
  try {
    decoder = new TextDecoder(charset);
  } catch {
    decoder = new TextDecoder('utf-8');
  }
  const reader = res.body.getReader();
  let total = 0;
  let text = '';
  try {
    for (;;) {
      const { done, value } = await Promise.race([reader.read(), aborted]);
      if (done) return { text: text + decoder.decode(), cut: false, failed: false };
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value as ArrayBuffer);
      const room = maxBytes - total;
      total += chunk.byteLength;
      if (chunk.byteLength > room) {
        reader.cancel().catch(() => undefined);
        // The decoder is not flushed: a character split by the cut is left out.
        return { text: text + decoder.decode(chunk.subarray(0, room), { stream: true }), cut: true, failed: false };
      }
      text += decoder.decode(chunk, { stream: true });
    }
  } catch {
    reader.cancel().catch(() => undefined);
    return { text: '', cut: false, failed: true };
  }
}

/** Test-only replacement for the final I/O call (never passed by production code). */
export type WebEgressImpl = { fetch?: typeof fetch };

// Declared under another name for the reason given at createEgress.
export const createWebEgress: (env: Env, cfg: Config, impl?: WebEgressImpl) => WebEgress = buildWebEgress;

function buildWebEgress(env: Env, cfg: Config, impl?: WebEgressImpl): WebEgress {
  const fetchImpl: typeof fetch = impl?.fetch ?? ((input, init) => fetch(input, init));

  /** Everything of a request that is checked before the key is read; internal or disabled when a rule is broken. */
  function checked(req: WebHttpRequest): { url: string; headers: Headers } {
    if (req === null || typeof req !== 'object' || req.tool === null || typeof req.tool !== 'object') throw new BridgeError('internal');
    const { id, host, auth } = req.tool;
    if (typeof id !== 'string' || !WEB_TOOL_ID.test(id) || typeof host !== 'string') throw new BridgeError('internal');
    if (checkWebHost(host, cfg.hostname) !== null) throw new BridgeError('disabled', { reason: 'web_host_refused' });
    if (!WEB_SEND_METHODS.has(req.method)) throw new BridgeError('internal');
    if (!Number.isFinite(req.timeoutMs) || req.timeoutMs <= 0 || req.timeoutMs > WEB_TIMEOUT_MS
      || !Number.isFinite(req.maxResponseBytes) || req.maxResponseBytes <= 0 || req.maxResponseBytes > WEB_RESPONSE_MAX_BYTES) {
      throw new BridgeError('internal');
    }
    if (typeof req.path !== 'string' || req.path.length > WEB_PATH_MAX_CHARS || !LINKED_PATH_RE.test(req.path)) throw new BridgeError('internal');
    const url = webUrl(host, req.path);
    if (url === null) throw new BridgeError('internal');
    if (req.body !== null && (typeof req.body !== 'string' || !WEB_SEND_BODY_METHODS.has(req.method)
      || new TextEncoder().encode(req.body).byteLength > WEB_BODY_MAX_BYTES)) {
      throw new BridgeError('internal');
    }
    const headers = new Headers();
    if (req.headers === null || typeof req.headers !== 'object') throw new BridgeError('internal');
    for (const [name, value] of Object.entries(req.headers)) {
      if (webHeaderNameProblem(name) !== null || headers.has(name) || typeof value !== 'string' || !WEB_HEADER_VALUE.test(value)) throw new BridgeError('internal');
      headers.set(name, value);
    }
    if (!headers.has('Accept')) headers.set('Accept', 'application/json, text/*;q=0.9, */*;q=0.1');
    headers.set('User-Agent', USER_AGENT);
    if (req.body !== null) headers.set('Content-Type', 'application/json');
    if (auth === null || typeof auth !== 'object') throw new BridgeError('internal');
    switch (auth.kind) {
      case 'none':
      case 'bearer':
        break;
      case 'basic':
        if (typeof auth.username !== 'string' || !WEB_BASIC_USER.test(auth.username)) throw new BridgeError('internal');
        break;
      case 'header':
        if (webHeaderNameProblem(auth.name) !== null || headers.has(auth.name)) throw new BridgeError('internal');
        break;
      case 'query':
        if (typeof auth.name !== 'string' || !WEB_QUERY_NAME.test(auth.name) || webQueryHas(req.path, auth.name)) throw new BridgeError('internal');
        break;
      default:
        throw new BridgeError('internal');
    }
    return { url, headers };
  }

  async function send(req: WebHttpRequest): Promise<WebHttpResponse> {
    // 1. Validate everything before the key is read.
    const { url: bare, headers } = checked(req);
    let url = bare;
    // 2. Only after validation: the key of this tool at this host, attached to this request and nothing else.
    const { id, host, auth } = req.tool;
    let scrub = (text: string, _cut: boolean): string => text;
    if (auth.kind !== 'none') {
      const key = await webToolKey(env, { id, host });
      if (key === null) throw new BridgeError('disabled', { reason: 'web_key_missing' });
      if (auth.kind === 'bearer') headers.set('Authorization', `Bearer ${key}`);
      else if (auth.kind === 'basic') headers.set('Authorization', `Basic ${base64OfBytes(new TextEncoder().encode(`${auth.username}:${key}`))}`);
      else if (auth.kind === 'header') headers.set(auth.name, key);
      else {
        const keyed = webUrl(host, `${req.path}${req.path.includes('?') ? '&' : '?'}${webEncode(auth.name)}=${webEncode(key)}`);
        if (keyed === null) throw new BridgeError('internal');
        url = keyed;
      }
      scrub = webScrubber(key, auth.kind === 'basic' ? auth.username : null);
    }

    // 3. One attempt. The deadline covers the headers and the body.
    const controller = new AbortController();
    const aborted = new Promise<never>((_resolve, reject) => {
      controller.signal.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
    });
    aborted.catch(() => undefined);
    const timer = setTimeout(() => controller.abort(), req.timeoutMs);
    try {
      let res: Response;
      try {
        res = await Promise.race([fetchImpl(url, {
          method: req.method, headers, ...(req.body !== null ? { body: req.body } : {}), redirect: 'manual', cache: 'no-store', signal: controller.signal,
        }), aborted]);
      } catch {
        // Never the cause: a runtime's message could quote the URL, and with it a query key.
        throw new BridgeError('upstream_unavailable', { reason: controller.signal.aborted ? 'timeout' : 'network' });
      }
      if (res.status === 0 || (res.status >= 300 && res.status < 400)) {
        res.body?.cancel().catch(() => undefined);
        throw new BridgeError('upstream_unavailable', { reason: 'redirect_rejected' });
      }
      const rawType = scrub(res.headers.get('content-type') ?? '', false);
      const type = (rawType.split(';', 1)[0] ?? '').trim().toLowerCase();
      const contentType = WEB_MEDIA_TYPE.test(type) ? type : null;
      const isText = contentType !== null && WEB_TEXT_TYPE.test(contentType);
      // Anything but text is not read: only whether there is a body at all.
      const read = await readWebText(res, isText ? req.maxResponseBytes : 0, WEB_CHARSET.exec(rawType)?.[1] ?? 'utf-8', aborted);
      const answer = (text: string, cut: boolean, bodyProblem: WebHttpResponse['bodyProblem']): WebHttpResponse =>
        ({ status: res.status, contentType, text, cut, bodyProblem });
      if (read.failed) return answer('', false, controller.signal.aborted ? 'timeout' : 'network');
      if (!isText) return answer('', false, read.cut ? 'type' : null);
      // R8, twice: the conversion can rebuild a key the first pass could not see (`&#43;`, `<wbr>`, a zero-width character).
      const raw = scrub(read.text, read.cut);
      const safe = WEB_HTML_TYPE.test(contentType) ? htmlToSafeFullText(raw.replace(WEB_ZERO_WIDTH_SPACE, '')).clean : sanitizeBodyText(raw);
      return answer(scrub(safe, read.cut), read.cut, null);
    } finally {
      clearTimeout(timer);
    }
  }

  return { send };
}
