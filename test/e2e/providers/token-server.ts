// The scripted sign-in side of the two mail providers for the end-to-end tests (S2), and the small kit the three scripted
// provider servers share (this file, graph-server.ts, gmail-server.ts). Test code. No real provider, account, token or
// address exists anywhere in it: every value is a fixture, and every token carries the word FAKE.
//
// WHAT IT STANDS FOR. Everything the OWNER'S BROWSER and the Worker's token requests meet before a mailbox is touched:
//   - the authorize endpoints (login.microsoftonline.com/<authority>/oauth2/v2.0/authorize, accounts.google.com/o/oauth2/v2/
//     auth), which the test "browser" visits with the Location of /owner/link/start (`authorize(url, consent)`), and which
//     answer the way the documentation says the real ones do: the client must be registered, the redirect URI must match
//     exactly, the scopes must be ones the provider has, PKCE must be S256, the flow parameters the product promises
//     (Microsoft prompt=select_account and response_mode=query; Google access_type=offline, prompt=consent and
//     include_granted_scopes=false) must be there. A scripted CONSENT says who signs in and what they tick: a scope left
//     unticked (granular consent), an extra known scope, a scope the product does not know, a refusal, no refresh token;
//   - the token endpoints (POST /<authority>/oauth2/v2.0/token, POST /token) with client_secret_post authentication checked
//     per app, the code single-use, the PKCE verifier checked against the challenge of the authorize request, the redirect
//     URI compared, Microsoft's refresh-token ROTATION (the old token keeps working, as documented, but every refresh is
//     recorded so a test can prove the NEWEST token is the one presented) and Google's NON-rotation, an id_token on the code
//     exchange (unsigned, as over TLS with client authentication) and, on a Microsoft REFRESH, an id_token naming ANOTHER
//     user (so that a product reading identity from a refresh would pin the wrong account), invalid_grant, and
//     Google's revoke endpoint (token in the form, nothing else);
//   - the bearer check the two mailbox servers use (`bearer()`): which identity and which scopes an access token carries.
//
// WHAT IT REFUSES, LOUDLY. Anything the product's egress table does not allow is a VIOLATION, recorded in `violations`
// (a test calls `assertClean()` after every scenario): a method other than GET, POST or PATCH; a PUT or DELETE; a path
// outside the table (the mailbox servers); /sendMail; an /upload/ path; a client secret anywhere but the token endpoint
// (in a query, a header or a body of any other request); client credentials on Google's revoke; an authorize request that
// breaks the flow rules above. A violation is also answered with an error status, but the test fails on the record, not
// on the status the product happens to survive.
import { b64urlEncode } from '../../../src/core/crypto';

// ---------------------------------------------------------------------------------------------------------------------
// The shared kit

export interface Recorded { method: string; url: URL; headers: Headers; body: string; bytes: Uint8Array }

export function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers } });
}

/** What the servers record as a failure of the PRODUCT (see the header). */
export class Violations {
  readonly list: string[] = [];
  add(who: string, what: string): void {
    this.list.push(`${who}: ${what}`);
  }
  assertNone(): void {
    if (this.list.length > 0) throw new Error(`the scripted providers saw requests the product must never send:\n  ${this.list.join('\n  ')}`);
  }
}

const enc = new TextEncoder();
const dec = new TextDecoder();
export const utf8 = (s: string): Uint8Array => enc.encode(s);
export const text = (b: Uint8Array): string => dec.decode(b);

/** Standard base64 with padding. */
export function b64(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
/** Strict standard base64 (padding required, alphabet checked); null when it is not. */
export function b64Decode(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) return null;
  try {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}
/** base64url, with or without padding (Gmail answers unpadded and accepts both). */
export function b64uEncode(bytes: Uint8Array, padded = false): string {
  const s = b64(bytes).replace(/\+/g, '-').replace(/\//g, '_');
  return padded ? s : s.replace(/=+$/, '');
}
export function b64uDecode(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*={0,2}$/.test(s)) return null;
  const std = s.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  return b64Decode(std + '='.repeat((4 - (std.length % 4)) % 4));
}

export async function s256(verifier: string): Promise<string> {
  return b64urlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(verifier))));
}

/** An unsigned JWT (what a token endpoint returns over TLS to an authenticated client). */
export function fakeIdToken(claims: Record<string, unknown>): string {
  return `${b64urlEncode('{"alg":"RS256","typ":"JWT"}')}.${b64urlEncode(JSON.stringify(claims))}.${b64urlEncode('not-a-signature')}`;
}

export interface MimeInput {
  from: string; to: string[]; subject: string; body: string; date?: string; messageId?: string; cc?: string[]; inReplyTo?: string;
  references?: string; html?: boolean; extra?: string[];
}
/** A small RFC 822 message with CRLF line ends (what the providers hold and deliver raw). */
export function mimeMessage(o: MimeInput): string {
  const head = [
    `From: ${o.from}`, `To: ${o.to.join(', ')}`, ...(o.cc !== undefined && o.cc.length > 0 ? [`Cc: ${o.cc.join(', ')}`] : []),
    `Subject: ${o.subject}`, `Date: ${o.date ?? 'Tue, 10 Nov 2026 09:30:00 +0000'}`, `Message-ID: ${o.messageId ?? '<fixture@example.org>'}`,
    ...(o.inReplyTo !== undefined ? [`In-Reply-To: ${o.inReplyTo}`] : []), ...(o.references !== undefined ? [`References: ${o.references}`] : []),
    'MIME-Version: 1.0', `Content-Type: ${o.html === true ? 'text/html' : 'text/plain'}; charset=utf-8`, ...(o.extra ?? []),
  ];
  return `${head.join('\r\n')}\r\n\r\n${o.body}\r\n`;
}

export interface ParsedMime { headers: { name: string; value: string }[]; body: string; raw: string }
/** Headers (unfolded) and body of a MIME text. Lenient about LF-only endings (a violation is the caller's to flag). */
export function parseMime(raw: string): ParsedMime {
  const m = /\r?\n\r?\n/.exec(raw);
  const head = m === null ? raw : raw.slice(0, m.index);
  const body = m === null ? '' : raw.slice(m.index + m[0].length);
  const unfolded = head.replace(/\r?\n[ \t]+/g, ' ');
  const headers: { name: string; value: string }[] = [];
  for (const line of unfolded.split(/\r?\n/)) {
    const i = line.indexOf(':');
    if (i > 0) headers.push({ name: line.slice(0, i), value: line.slice(i + 1).trim() });
  }
  return { headers, body, raw };
}
export function headerOf(p: ParsedMime, name: string): string | null {
  return p.headers.find((h) => h.name.toLowerCase() === name.toLowerCase())?.value ?? null;
}
/** The addresses of an address-list header value (`Name <a@b>, c@d` → ['a@b', 'c@d']). */
export function addressesOf(v: string | null): string[] {
  if (v === null || v.trim() === '') return [];
  return v.split(',').map((s) => {
    const m = /<([^>]+)>/.exec(s);
    return (m?.[1] ?? s).trim();
  }).filter((s) => s.length > 0);
}
export function nameAddress(v: string): { name: string; address: string } {
  const m = /^(.*?)\s*<([^>]*)>$/.exec(v.trim());
  return m === null ? { name: v.trim(), address: v.trim() } : { name: (m[1] ?? '').replace(/^"|"$/g, '').trim(), address: m[2] ?? '' };
}

/** A request's body must not carry a client secret, and nothing else must either (query, headers, body). */
export function clientSecretIn(r: Recorded): boolean {
  if (/client_secret/i.test(r.url.search) || /client_secret/i.test(r.body)) return true;
  for (const [k, v] of r.headers) if (/client_secret/i.test(k) || /client_secret/i.test(v)) return true;
  return false;
}

/** The text of an error answer's description: every scripted error carries this canary, so a leak is detectable. */
export const PROVIDER_ERROR_CANARY = 'zqPROVIDERERRORcanary9V';

// ---------------------------------------------------------------------------------------------------------------------
// The sign-in side

export type Provider = 'microsoft' | 'google';

/** The tenant personal Microsoft accounts sign in to. */
export const PERSONAL_TENANT = '9188040d-6c67-4c5b-b112-36a304b66dad';
const GRAPH = 'https://graph.microsoft.com/';
const GSCOPE = 'https://www.googleapis.com/auth/';
const MS_OIDC: readonly string[] = ['openid', 'profile', 'email', 'offline_access'];
const MS_GRAPH_SCOPES: readonly string[] = ['user.read', 'mail.read', 'mail.readwrite', 'mail.send'];
const G_SCOPES: readonly string[] = ['openid', 'email', 'profile', `${GSCOPE}userinfo.email`, `${GSCOPE}userinfo.profile`, `${GSCOPE}gmail.readonly`, `${GSCOPE}gmail.modify`];
/** A scope no mail account of this product may carry (Google: permanent delete; Microsoft: files). */
export const UNKNOWN_SCOPE: Readonly<Record<Provider, string>> = Object.freeze({ google: 'https://mail.google.com/', microsoft: 'Files.ReadWrite.All' });

export interface Identity {
  key: string; provider: Provider; address: string; displayName: string;
  /** Microsoft: tenant and object id (personal accounts: PERSONAL_TENANT). */
  tid?: string; oid?: string;
  /** What Graph /me reports as `id` (default: oid). */
  meId?: string;
  /** Google: the stable subject, and `hd` for a Workspace account. */
  sub?: string; hd?: string;
}

export interface AppReg {
  provider: Provider; clientId: string; secret: string; redirectUri: string;
  /** Microsoft: the audience of the registration (`common`, `organizations`, `consumers` or a tenant id). */
  audience: string;
}

/** What the signed-in user does on the consent screen. */
export interface Consent {
  identity: string;
  /** Scopes left unticked (granular consent). Names as the product sends them or bare (`Mail.ReadWrite`, `gmail.modify`). */
  untick?: string[];
  /** Known scopes granted in addition to the request. */
  extra?: string[];
  /** Granted although the product does not know them (a refusal case). */
  unknown?: string[];
  /** The browser comes back with this error instead of a code (access_denied, consent_required, interaction_required, admin_policy_enforced). */
  deny?: string;
  /** The code exchange will answer without a refresh token. */
  noRefreshToken?: boolean;
}

interface Grant {
  id: number; provider: Provider; identity: string; clientId: string; scopes: Set<string>; refresh: Set<string>; revoked: boolean;
}
interface Code {
  provider: Provider; clientId: string; redirectUri: string; challenge: string; grant: Grant; used: boolean; offline: boolean; noRefresh: boolean;
}
interface RefreshRec { grant: Grant; token: string }
interface Access { grant: Grant; expired: boolean }

export interface RefreshLogEntry { provider: Provider; token: string; scope: string | null; clientId: string | null }
export interface AuthorizeSeen {
  provider: Provider; clientId: string; authority: string | null; scope: string[]; loginHint: string | null; state: string; redirectUri: string;
  prompt: string | null; codeChallenge: string;
}

/** Normalizes a scope: lowercase, Graph prefix removed (Microsoft); Google's gmail scopes by their URL. */
function norm(provider: Provider, s: string): string {
  return provider === 'google' ? s : s.toLowerCase().replace(/^https:\/\/graph\.microsoft\.com\//, '');
}
const OIDC_ONLY = (s: string): boolean => MS_OIDC.includes(s.toLowerCase()) || s === 'openid' || s === 'email' || s === 'profile';

export interface AuthOptions {
  /** How Microsoft spells Graph scopes in its answers: `Mail.Read` ('short', default) or the full URL. */
  scopeForm?: 'short' | 'url';
  /** Microsoft: a refresh invalidates the refresh token it was given (documented as NOT done; default false). */
  strictRotation?: boolean;
  /** Microsoft: the scope of an answer also lists what the user consented to before (UNCONFIRMED at Microsoft; default false). */
  reportEarlierConsents?: boolean;
}

export class ProviderAuth {
  readonly violations: Violations;
  readonly requests: Recorded[] = [];
  readonly apps = new Map<string, AppReg>();
  readonly identities = new Map<string, Identity>();
  readonly authorizeLog: AuthorizeSeen[] = [];
  readonly refreshLog: RefreshLogEntry[] = [];
  readonly revocations: { token: string; ok: boolean }[] = [];
  readonly opts: Required<AuthOptions>;
  private seq = 0;
  private readonly codes = new Map<string, Code>();
  private readonly refreshes = new Map<string, RefreshRec>();
  private readonly accesses = new Map<string, Access>();
  private readonly grants: Grant[] = [];
  /** identity key + client id → every scope consented so far (Microsoft's earlier consents). */
  private readonly consented = new Map<string, Set<string>>();
  private readonly failures: { provider: Provider; grant: string; status: number; error: string }[] = [];

  constructor(violations: Violations = new Violations(), o: AuthOptions = {}) {
    this.violations = violations;
    this.opts = { scopeForm: o.scopeForm ?? 'short', strictRotation: o.strictRotation ?? false, reportEarlierConsents: o.reportEarlierConsents ?? false };
  }

  registerApp(app: AppReg): void {
    this.apps.set(`${app.provider}:${app.clientId}`, { ...app });
  }
  addIdentity(i: Identity): void {
    this.identities.set(i.key, { ...i });
  }
  identity(key: string): Identity {
    const i = this.identities.get(key);
    if (i === undefined) throw new Error(`no scripted identity ${key}`);
    return i;
  }

  // ---- switches ----
  /** The next `grant` ('authorization_code' | 'refresh_token' | '*') request of `provider` answers this OAuth error. */
  failNextToken(provider: Provider, grant: 'authorization_code' | 'refresh_token' | '*', error: string, status = 400): void {
    this.failures.push({ provider, grant, status, error });
  }
  /** Every access token of `provider` (or all) is expired: the next API call answers 401 and the product refreshes. */
  expireAccess(provider?: Provider): void {
    for (const a of this.accesses.values()) if (provider === undefined || a.grant.provider === provider) a.expired = true;
  }
  /** Ends every grant of `identity` at the provider (the user revoked the app, or a password change): invalid_grant from now on. */
  revokeGrantsOf(identity: string): void {
    for (const g of this.grants) if (g.identity === identity) g.revoked = true;
  }
  /** The scopes the grants of `identity` carry now (normalized names). */
  scopesOf(identity: string): string[] {
    const out = new Set<string>();
    for (const g of this.grants) if (g.identity === identity && !g.revoked) for (const s of g.scopes) out.add(s);
    return [...out];
  }
  refreshTokensOf(identity: string): string[] {
    const out: string[] = [];
    for (const g of this.grants) if (g.identity === identity) out.push(...g.refresh);
    return out;
  }

  // ---- the authorize endpoints (what the owner's browser visits) ----

  /**
   * The owner's browser follows `location` (the Location of /owner/link/start), the user does what `consent` says, and the
   * provider redirects back: returns the callback URL. A request that breaks the flow rules is a violation and answers
   * the provider's own error redirect (or throws when it has nowhere to redirect to, as the real page would show an error).
   */
  async authorize(location: string, consent: Consent): Promise<string> {
    const u = new URL(location);
    const who = 'authorize';
    let provider: Provider;
    let authority: string | null = null;
    if (u.hostname === 'login.microsoftonline.com') {
      provider = 'microsoft';
      const m = /^\/([^/]+)\/oauth2\/v2\.0\/authorize$/.exec(u.pathname);
      if (m === null) throw new Error(this.violate(who, `a Microsoft authorize path outside /<authority>/oauth2/v2.0/authorize: ${u.pathname}`));
      authority = decodeURIComponent(m[1] ?? '');
    } else if (u.hostname === 'accounts.google.com' && u.pathname === '/o/oauth2/v2/auth') {
      provider = 'google';
    } else {
      throw new Error(this.violate(who, `the sign-in sent the browser to ${u.hostname}${u.pathname}`));
    }
    const q = u.searchParams;
    const clientId = q.get('client_id') ?? '';
    const app = this.apps.get(`${provider}:${clientId}`);
    if (app === undefined) throw new Error(this.violate(who, `${provider}: client_id ${clientId} is not registered`));
    const redirectUri = q.get('redirect_uri') ?? '';
    if (redirectUri !== app.redirectUri) throw new Error(this.violate(who, `${provider}: redirect_uri ${redirectUri} is not the registered ${app.redirectUri}`));
    if (new URL(redirectUri).search !== '') this.violate(who, 'the redirect URI carries a query string (not allowed for apps that sign in personal accounts)');
    const state = q.get('state') ?? '';
    if (state === '') this.violate(who, 'no state');
    if (q.get('response_type') !== 'code') this.violate(who, `response_type ${q.get('response_type') ?? ''}`);
    const challenge = q.get('code_challenge') ?? '';
    if (q.get('code_challenge_method') !== 'S256' || !/^[A-Za-z0-9_-]{43}$/.test(challenge)) this.violate(who, 'PKCE: S256 and a 43-character challenge are required');
    if (provider === 'microsoft') {
      if (q.get('response_mode') !== 'query') this.violate(who, `Microsoft response_mode ${q.get('response_mode') ?? '(absent)'}`);
      if (q.get('prompt') !== 'select_account') this.violate(who, `Microsoft prompt ${q.get('prompt') ?? '(absent)'}`);
      if (authority !== null && !(['common', 'organizations', 'consumers'].includes(authority) || /^[0-9a-f-]{36}$/.test(authority) || /^[a-z0-9.-]{3,253}$/.test(authority))) {
        this.violate(who, `Microsoft authority ${authority}`);
      }
      if (authority !== app.audience && app.audience !== 'common') this.violate(who, `Microsoft authority ${authority ?? ''} differs from the app's audience ${app.audience}`);
    } else {
      if (q.get('access_type') !== 'offline') this.violate(who, 'Google access_type must be offline for a refresh token');
      if (q.get('prompt') !== 'consent') this.violate(who, 'Google prompt must be consent for a refresh token');
      if (q.get('include_granted_scopes') !== 'false') this.violate(who, 'Google include_granted_scopes must be false');
    }
    const requested = (q.get('scope') ?? '').split(' ').filter((s) => s.length > 0);
    const known = (s: string): boolean => (provider === 'google' ? G_SCOPES.includes(s) : OIDC_ONLY(s) || MS_GRAPH_SCOPES.includes(norm('microsoft', s)));
    for (const s of requested) if (!known(s)) return this.errorRedirect(redirectUri, state, 'invalid_scope', provider);
    if (provider === 'microsoft') {
      // "scopes must all be from a single resource": Graph scopes by URL or bare name, never mixed with another resource.
      for (const s of requested) if (/^https:\/\//i.test(s) && !s.toLowerCase().startsWith(GRAPH)) return this.errorRedirect(redirectUri, state, 'invalid_scope', provider);
    }
    this.authorizeLog.push({
      provider, clientId, authority, scope: requested, loginHint: q.get('login_hint'), state, redirectUri, prompt: q.get('prompt'), codeChallenge: challenge,
    });
    if (consent.deny !== undefined) return this.errorRedirect(redirectUri, state, consent.deny, provider);
    const id = this.identities.get(consent.identity);
    if (id === undefined || id.provider !== provider) throw new Error(`the scripted consent names ${consent.identity}, which is no ${provider} identity`);
    if (provider === 'microsoft') {
      const personal = id.tid === PERSONAL_TENANT;
      const aud = app.audience;
      if ((aud === 'consumers' && !personal) || (aud === 'organizations' && personal) || (/^[0-9a-f-]{36}$/.test(aud) && aud !== id.tid)) {
        return this.errorRedirect(redirectUri, state, 'unauthorized_client', provider);
      }
    }
    const untick = new Set((consent.untick ?? []).map((s) => norm(provider, s.startsWith('gmail.') ? `${GSCOPE}${s}` : s)));
    const granted = new Set<string>();
    for (const s of requested) if (!untick.has(norm(provider, s))) granted.add(norm(provider, s));
    for (const s of consent.extra ?? []) granted.add(norm(provider, s.startsWith('gmail.') ? `${GSCOPE}${s}` : s));
    for (const s of consent.unknown ?? []) granted.add(norm(provider, s));
    if (this.opts.reportEarlierConsents && provider === 'microsoft') for (const s of this.consented.get(`${id.key}|${clientId}`) ?? []) granted.add(s);
    const mem = this.consented.get(`${id.key}|${clientId}`) ?? new Set<string>();
    for (const s of granted) mem.add(s);
    this.consented.set(`${id.key}|${clientId}`, mem);
    const grant: Grant = { id: ++this.seq, provider, identity: id.key, clientId, scopes: granted, refresh: new Set(), revoked: false };
    this.grants.push(grant);
    const code = provider === 'microsoft' ? `0.FAKEcode${this.token(40)}` : `4/0FAKEcode${this.token(40)}`;
    this.codes.set(code, {
      provider, clientId, redirectUri, challenge, grant, used: false, offline: q.get('access_type') === 'offline' && q.get('prompt') === 'consent',
      noRefresh: consent.noRefreshToken === true,
    });
    const back = new URL(redirectUri);
    back.searchParams.set('code', code);
    back.searchParams.set('state', state);
    if (provider === 'google') {
      back.searchParams.set('scope', [...granted].join(' '));
      back.searchParams.set('authuser', '0');
      back.searchParams.set('prompt', 'consent');
    } else {
      back.searchParams.set('session_state', `FAKE-session-${this.token(12)}`);
    }
    return back.toString();
  }

  private errorRedirect(redirectUri: string, state: string, error: string, provider: Provider): string {
    const back = new URL(redirectUri);
    back.searchParams.set('error', error);
    back.searchParams.set('error_description', `${provider} says ${error} ${PROVIDER_ERROR_CANARY}`);
    back.searchParams.set('state', state);
    return back.toString();
  }

  private violate(who: string, what: string): string {
    this.violations.add(who, what);
    return `${who}: ${what}`;
  }

  private token(n: number): string {
    const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    const b = crypto.getRandomValues(new Uint8Array(n));
    let s = '';
    for (const x of b) s += a[x % a.length];
    return s;
  }

  // ---- the token and revoke endpoints (what the Worker's egress calls) ----

  /** Whether this host and path are one of this class's endpoints. */
  handles(url: URL): boolean {
    return url.hostname === 'login.microsoftonline.com' || (url.hostname === 'oauth2.googleapis.com');
  }

  async fetch(r: Recorded): Promise<Response> {
    this.requests.push(r);
    const who = `${r.url.hostname}${r.url.pathname}`;
    if (r.method !== 'POST') {
      this.violate(who, `${r.method} (only POST reaches a token or revoke endpoint)`);
      return json(405, { error: 'invalid_request' });
    }
    if (r.url.search !== '') this.violate(who, `a query string on a token endpoint: ${r.url.search}`);
    if (!(r.headers.get('Content-Type') ?? '').toLowerCase().startsWith('application/x-www-form-urlencoded')) {
      this.violate(who, 'the body is not application/x-www-form-urlencoded');
    }
    const form = new URLSearchParams(r.body);
    if (r.url.hostname === 'login.microsoftonline.com') {
      const m = /^\/([^/]+)\/oauth2\/v2\.0\/token$/.exec(r.url.pathname);
      if (m === null) {
        this.violate(who, 'a Microsoft path that is no token endpoint');
        return json(404, { error: 'invalid_request' });
      }
      return this.token_('microsoft', decodeURIComponent(m[1] ?? ''), form);
    }
    if (r.url.pathname === '/token') return this.token_('google', null, form);
    if (r.url.pathname === '/revoke') return this.revoke(form);
    this.violate(who, 'a path that is no oauth2.googleapis.com endpoint the product uses');
    return json(404, { error: 'invalid_request' });
  }

  private oauthError(provider: Provider, status: number, error: string, desc: string): Response {
    const base: Record<string, unknown> = { error, error_description: `${desc} ${PROVIDER_ERROR_CANARY}` };
    if (provider === 'microsoft') {
      Object.assign(base, { error_codes: [70008], timestamp: '2026-11-18 10:00:00Z', trace_id: 'FAKE-trace', correlation_id: 'FAKE-correlation' });
    }
    return json(status, base);
  }

  private scopeString(provider: Provider, scopes: Iterable<string>): string {
    const out: string[] = [];
    for (const s of scopes) {
      if (provider === 'google') out.push(s);
      else if (MS_GRAPH_SCOPES.includes(s)) {
        const name = s.split('.').map((p) => p.charAt(0).toUpperCase() + p.slice(1)).join('.').replace('Readwrite', 'ReadWrite');
        out.push(this.opts.scopeForm === 'url' ? `${GRAPH}${name}` : name);
      } else out.push(s);
    }
    return out.join(' ');
  }

  private async token_(provider: Provider, authority: string | null, form: URLSearchParams): Promise<Response> {
    const who = provider === 'microsoft' ? `ms-token/${authority ?? ''}` : 'google-token';
    const clientId = form.get('client_id') ?? '';
    const app = this.apps.get(`${provider}:${clientId}`);
    const secret = form.get('client_secret');
    if (app === undefined || secret === null || secret !== app.secret) {
      return this.oauthError(provider, 401, 'invalid_client', provider === 'microsoft' ? 'AADSTS7000215: Invalid client secret provided.' : 'Unauthorized');
    }
    if (provider === 'microsoft' && authority !== null && app.audience !== 'common' && authority !== app.audience && authority !== 'common') {
      this.violate(who, `the token path authority ${authority} is not the app's ${app.audience}`);
    }
    const grantType = form.get('grant_type') ?? '';
    const fi = this.failures.findIndex((f) => f.provider === provider && (f.grant === '*' || f.grant === grantType));
    if (fi >= 0) {
      const f = this.failures.splice(fi, 1)[0]!;
      return this.oauthError(provider, f.status, f.error, 'scripted failure');
    }
    if (grantType === 'authorization_code') return this.exchange(provider, app, form);
    if (grantType === 'refresh_token') return this.refresh(provider, app, form);
    return this.oauthError(provider, 400, 'unsupported_grant_type', 'unsupported');
  }

  private idTokenFor(provider: Provider, id: Identity, grant: Grant, decoy: boolean): string {
    const now = Math.floor(Date.now() / 1000);
    if (provider === 'microsoft') {
      const tid = id.tid ?? '';
      return fakeIdToken({
        aud: grant.clientId, iss: `https://login.microsoftonline.com/${tid}/v2.0`, iat: now, nbf: now, exp: now + 3600, sub: `FAKE-pairwise-${id.key}`,
        oid: decoy ? '99999999-9999-9999-9999-999999999999' : id.oid, tid, preferred_username: id.address, name: id.displayName, ver: '2.0',
      });
    }
    return fakeIdToken({
      iss: 'https://accounts.google.com', azp: grant.clientId, aud: grant.clientId, sub: id.sub, iat: now, exp: now + 3600,
      ...(id.hd !== undefined ? { hd: id.hd } : {}),
    });
  }

  private issueAccess(grant: Grant): string {
    const t = `FAKE-${grant.provider === 'microsoft' ? 'ms' : 'g'}-access-${String(++this.seq).padStart(6, '0')}-${this.token(8)}`;
    this.accesses.set(t, { grant, expired: false });
    return t;
  }

  private newRefresh(grant: Grant): string {
    const t = `FAKE-${grant.provider === 'microsoft' ? 'ms' : 'g'}-refresh-${String(++this.seq).padStart(6, '0')}-${this.token(16)}`;
    grant.refresh.add(t);
    this.refreshes.set(t, { grant, token: t });
    return t;
  }

  private async exchange(provider: Provider, app: AppReg, form: URLSearchParams): Promise<Response> {
    const code = this.codes.get(form.get('code') ?? '');
    if (code === undefined || code.clientId !== app.clientId) return this.oauthError(provider, 400, 'invalid_grant', provider === 'microsoft' ? 'AADSTS70000: the code is invalid or expired' : 'Bad Request');
    if (code.used) {
      code.grant.revoked = true;   // a replayed code ends what it issued (RFC 6749 §4.1.2)
      return this.oauthError(provider, 400, 'invalid_grant', provider === 'microsoft' ? 'AADSTS54005: code already redeemed' : 'Bad Request');
    }
    code.used = true;
    if ((form.get('redirect_uri') ?? '') !== code.redirectUri) return this.oauthError(provider, 400, 'invalid_grant', 'redirect_uri mismatch');
    const verifier = form.get('code_verifier') ?? '';
    if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(verifier) || (await s256(verifier)) !== code.challenge) {
      return this.oauthError(provider, 400, 'invalid_grant', provider === 'microsoft' ? 'AADSTS501481: the code_verifier does not match the code_challenge' : 'Missing code verifier.');
    }
    const grant = code.grant;
    const id = this.identity(grant.identity);
    if (provider === 'microsoft' && form.has('scope')) {
      for (const s of (form.get('scope') ?? '').split(' ').filter((x) => x.length > 0)) {
        if (!OIDC_ONLY(s) && !grant.scopes.has(norm('microsoft', s))) return this.oauthError(provider, 400, 'invalid_grant', 'AADSTS65001: consent is missing');
      }
    }
    const body: Record<string, unknown> = {
      token_type: 'Bearer', expires_in: 3599, access_token: this.issueAccess(grant),
      scope: this.scopeString(provider, provider === 'microsoft' ? [...grant.scopes, 'openid', 'profile', 'email'] : grant.scopes),
    };
    if (provider === 'microsoft') body.ext_expires_in = 3599;
    const wantsRefresh = provider === 'microsoft' ? grant.scopes.has('offline_access') : code.offline;
    if (wantsRefresh && !code.noRefresh) body.refresh_token = this.newRefresh(grant);
    if (grant.scopes.has('openid')) body.id_token = this.idTokenFor(provider, id, grant, false);
    return json(200, body, { 'Cache-Control': 'no-store' });
  }

  private refresh(provider: Provider, app: AppReg, form: URLSearchParams): Response {
    const token = form.get('refresh_token') ?? '';
    const scope = form.get('scope');
    this.refreshLog.push({ provider, token, scope, clientId: form.get('client_id') });
    const rec = this.refreshes.get(token);
    if (rec === undefined || rec.grant.revoked || rec.grant.clientId !== app.clientId) {
      return this.oauthError(provider, 400, 'invalid_grant', provider === 'microsoft' ? 'AADSTS70008: the refresh token has expired or is revoked' : 'Token has been expired or revoked.');
    }
    const grant = rec.grant;
    if (scope !== null) {
      for (const s of scope.split(' ').filter((x) => x.length > 0)) {
        if (!OIDC_ONLY(s) && !grant.scopes.has(norm(provider, s))) return this.oauthError(provider, 400, 'invalid_scope', 'AADSTS70011: the scope was not consented');
      }
    }
    const body: Record<string, unknown> = {
      token_type: 'Bearer', expires_in: 3599, access_token: this.issueAccess(grant),
      scope: this.scopeString(provider, provider === 'microsoft' ? [...grant.scopes, 'openid', 'profile', 'email'] : grant.scopes),
    };
    if (provider === 'microsoft') {
      body.ext_expires_in = 3599;
      body.refresh_token = this.newRefresh(grant);   // rotation: every use returns a fresh token
      if (this.opts.strictRotation) grant.refresh.delete(token), this.refreshes.delete(token);
      // A refresh-grant id_token is unsigned and "shouldn't be relied on": this one names ANOTHER user on purpose.
      if (grant.scopes.has('openid')) body.id_token = this.idTokenFor(provider, this.identity(grant.identity), grant, true);
    }
    return json(200, body, { 'Cache-Control': 'no-store' });
  }

  private revoke(form: URLSearchParams): Response {
    const who = 'google-revoke';
    for (const k of form.keys()) if (k !== 'token') this.violate(who, `the revoke form carries ${k} (the token only)`);
    const token = form.get('token') ?? '';
    const rec = this.refreshes.get(token);
    const acc = this.accesses.get(token);
    const grant = rec?.grant ?? acc?.grant ?? null;
    if (grant === null || grant.provider !== 'google' || grant.revoked) {
      this.revocations.push({ token, ok: false });
      return json(400, { error: 'invalid_token', error_description: 'Token expired or revoked' });
    }
    grant.revoked = true;
    this.revocations.push({ token, ok: true });
    return json(200, {});
  }

  // ---- for the mailbox servers ----

  /**
   * The identity and scopes of the `Authorization` header value, or why not: 'missing' (no bearer), 'invalid' (unknown,
   * expired, or its grant revoked). Scopes are normalized (Microsoft: lowercase without the Graph prefix; Google: URLs).
   */
  bearer(provider: Provider, header: string | null): { identity: Identity; scopes: ReadonlySet<string> } | 'missing' | 'invalid' {
    const m = /^Bearer (.+)$/.exec(header ?? '');
    if (m === null) return 'missing';
    const a = this.accesses.get(m[1] ?? '');
    if (a === undefined || a.expired || a.grant.revoked || a.grant.provider !== provider) return 'invalid';
    return { identity: this.identity(a.grant.identity), scopes: a.grant.scopes };
  }

  /** Whether any scope of `need` is among `have` (Microsoft: Mail.ReadWrite also serves Mail.Read; Google: gmail.modify serves readonly). */
  static allows(provider: Provider, have: ReadonlySet<string>, need: 'read' | 'write' | 'send' | 'identity'): boolean {
    if (provider === 'microsoft') {
      if (need === 'identity') return have.has('user.read');
      if (need === 'read') return have.has('mail.read') || have.has('mail.readwrite');
      if (need === 'write') return have.has('mail.readwrite');
      return have.has('mail.send');
    }
    if (need === 'identity' || need === 'read') return have.has(`${GSCOPE}gmail.readonly`) || have.has(`${GSCOPE}gmail.modify`);
    return have.has(`${GSCOPE}gmail.modify`);
  }
}
