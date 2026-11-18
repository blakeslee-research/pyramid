// Egress — the ONLY module that imports 'cloudflare:sockets' or calls fetch() for upstream traffic (DESIGN §6.5, SEC-23).
// Targets are hard-coded; no env var can change them. `impl` (tests only) replaces just the final I/O call;
// every validation below always runs.
import { connect as socketConnect } from 'cloudflare:sockets';
import type { Config } from './config';
import type { Env } from './env';
import { BridgeError } from './errors';
import { withRetry } from './retry';
import { appClientSecret, basicAuthorization } from './secrets';
import type { ByteTransport } from './transport';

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
}
export interface DavHttpResponse { status: number; headers: Headers; body: string; finalUrl: string }

export interface Egress {
  openTcp(service: TcpService, timeoutMs: number): Promise<ByteTransport>;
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

/** Wraps a workerd socket as a ByteTransport. STARTTLS keeps the pinned hostname. */
function wrapSocket(socket: Socket, hostname: string, canStartTls: boolean): ByteTransport {
  const t: ByteTransport = {
    readable: socket.readable as ReadableStream<Uint8Array>,
    writable: socket.writable as WritableStream<Uint8Array>,
    opened: socket.opened.then(() => undefined),
    closed: socket.closed,
    close: () => socket.close(),
  };
  if (canStartTls) {
    return { ...t, startTls: () => wrapSocket(socket.startTls({ expectedServerHostname: hostname }), hostname, false) };
  }
  return t;
}

const defaultConnect: ConnectFn = (addr, opts) =>
  wrapSocket(socketConnect(addr, { secureTransport: opts.secureTransport, allowHalfOpen: false }), addr.hostname, opts.secureTransport === 'starttls');

/** Validates a DAV URL against the pin; returns the parsed URL (fragment removed) or null. */
function validateDavUrl(raw: string): URL | null {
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
  if (!DAV_HOST_RE.test(u.hostname)) return null;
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

  async function openTcp(service: TcpService, timeoutMs: number): Promise<ByteTransport> {
    if (service !== 'imap' && service !== 'smtp') throw new BridgeError('internal');
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new BridgeError('internal');
    const target = TCP_TARGETS[service];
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
    let url = validateDavUrl(req.url);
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
    if (cfg.dav === null) throw new BridgeError('disabled');
    const authorization = basicAuthorization(env, cfg.dav.user, 'APPLE_APP_PASSWORD');
    if (authorization === null) throw new BridgeError('disabled');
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
              next = validateDavUrl(new URL(location, url).href);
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
