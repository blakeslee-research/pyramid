// OAuth 2.0 with the two REST mail providers, per panel app (S2; DESIGN §14.3, GATEWAY-DESIGN §8.6): the authorization
// URL the owner's browser is sent to, the authorization-code and refresh-token grants (through egress.linkedFetch, which
// attaches the app's client credentials itself), the scope sets per provider and switch combination, the granted-scope
// check against the KNOWN UNIVERSE of mail permissions, the scope floor read at call time, and Google's revocation.
//
// Scope sets (plan §3.6; the full Graph URL form is sent):
//   Microsoft  read only                  openid profile offline_access User.Read Mail.Read
//              write, or send+draft-only  openid profile offline_access User.Read Mail.ReadWrite
//              send, draft-only off       openid profile offline_access User.Read Mail.ReadWrite Mail.Send
//   Google     read only                  openid gmail.readonly
//              write or send              openid gmail.modify   (gmail.modify includes drafts and sending)
// Draft-only at Microsoft is structural when it is on at sign-in (no Mail.Send is requested); at Google it is enforced by
// the gateway. A granted scope outside the universe (Google's https://mail.google.com/, Microsoft Files.*, …) refuses the
// sign-in; a KNOWN mail scope beyond what the switches need is accepted, stored, and blocked inside Pyramid by the
// per-call abilities pin (the panel warns).
//
// Error reasons and hints stay keyed by the REST kind (`m365`, `gmail`) exactly as before S2, so the recorded linked
// answers and the kit's restatement (src/gateway/kit.ts linkedStatusError) stay equal.
import type { Config } from '../../core/config';
import type { AppDeps } from '../../core/context';
import type { LinkedHttpResponse } from '../../core/egress';
import { BridgeError } from '../../core/errors';
import { LIMITS } from '../../core/limits';
import type { LinkProvider } from '../../core/state';
import type { AppId } from '../../settings/doc';

export type { AppId } from '../../settings/doc';
/** The provider of a panel app and of a `links` row. */
export type AppProvider = LinkProvider;
/** The REST kind of a provider: the prefix of error reasons (`m365_throttled`, `gmail_rejected`) and of the hints. */
export type RestKind = 'm365' | 'gmail';

/** One panel app as OAuth needs it (PanelApp without its label and secret reference, plus its id). */
export interface OAuthApp { id: AppId; provider: AppProvider; clientId: string; authority: string }
/** The operations a sign-in asks for (the account's switches after read-only, or read only). */
export interface ScopeOps { read: boolean; write: boolean; send: boolean }
/** What a set of granted scopes allows: read mail, write (drafts, moves, flags, trash), submit (send). */
export interface ScopeAbilities { read: boolean; write: boolean; send: boolean }
/** checkGranted's answer. */
export type GrantCheck = 'ok' | 'missing' | 'unknown';

export const KIND_OF: Readonly<Record<AppProvider, RestKind>> = Object.freeze({ microsoft: 'm365', google: 'gmail' });
/** The provider a `links` row names for each REST kind. */
export const LINK_PROVIDER_OF: Readonly<Record<RestKind, LinkProvider>> = Object.freeze({ m365: 'microsoft', gmail: 'google' });
/** Display names in error hints (unchanged from before S2: the kit restates them). */
export const PROVIDER_NAMES: Readonly<Record<RestKind, string>> = Object.freeze({ m365: 'Microsoft 365', gmail: 'Gmail' });
/** Display names of the providers on the owner pages. */
export const PROVIDER_LABELS: Readonly<Record<AppProvider, string>> = Object.freeze({ microsoft: 'Microsoft', google: 'Google' });

const GRAPH = 'https://graph.microsoft.com/';
const GOOGLE = 'https://www.googleapis.com/auth/';
/** Microsoft's tenant of personal accounts (Outlook.com and other Microsoft accounts). */
export const MS_PERSONAL_TENANT = '9188040d-6c67-4c5b-b112-36a304b66dad';

/**
 * The known universe, as normalized names. Microsoft: lowercase, Graph resource prefix (URL or application id) removed.
 * Google: an exact table of the strings Google returns (the userinfo.* forms are how Google reports `email`/`profile`).
 */
const MS_UNIVERSE: ReadonlySet<string> = new Set(['openid', 'profile', 'email', 'offline_access', 'user.read', 'mail.read', 'mail.readwrite', 'mail.send']);
const GOOGLE_TABLE: ReadonlyMap<string, string> = new Map([
  ['openid', 'openid'], ['email', 'email'], ['profile', 'profile'],
  [`${GOOGLE}userinfo.email`, 'email'], [`${GOOGLE}userinfo.profile`, 'profile'],
  [`${GOOGLE}gmail.readonly`, 'gmail.readonly'], [`${GOOGLE}gmail.modify`, 'gmail.modify'],
]);
/** The normalized names that carry mail access (the only ones the floor and the narrowing look at). */
const MAIL_SCOPES: ReadonlySet<string> = new Set(['mail.read', 'mail.readwrite', 'mail.send', 'gmail.readonly', 'gmail.modify']);
/** A scope string as the token endpoints and `links` hold them: printable, no space, at most 256 characters. */
const SCOPE_RE = /^[!-~]{1,256}$/;

/** The normalized name of `s` for `provider`, or null when it is outside the known universe. */
export function normalizeScope(provider: AppProvider, s: string): string | null {
  if (typeof s !== 'string') return null;
  if (provider === 'google') return GOOGLE_TABLE.get(s) ?? null;
  const n = s.toLowerCase().replace(/^https:\/\/graph\.microsoft\.com\//, '').replace(/^00000003-0000-0000-c000-000000000000\//, '');
  return MS_UNIVERSE.has(n) ? n : null;
}

/** A space-separated scope string as a de-duplicated list (order kept); null when absent, empty, malformed or over 32. */
export function parseScopes(s: unknown): string[] | null {
  if (typeof s !== 'string') return null;
  const parts = s.trim().split(/\s+/).filter((x) => x.length > 0);
  if (parts.length === 0 || !parts.every((x) => SCOPE_RE.test(x))) return null;
  const out = [...new Set(parts)];
  return out.length <= 32 ? out : null;
}

/** The scopes a sign-in asks for (plan §3.6), in the documented order and full form. */
export function requestedScopes(provider: AppProvider, ops: ScopeOps, draftOnly: boolean): string[] {
  const writes = ops.write === true || ops.send === true;
  if (provider === 'google') return ['openid', `${GOOGLE}${writes ? 'gmail.modify' : 'gmail.readonly'}`];
  const out = ['openid', 'profile', 'offline_access', `${GRAPH}User.Read`];
  if (!writes) return [...out, `${GRAPH}Mail.Read`];
  out.push(`${GRAPH}Mail.ReadWrite`);
  if (ops.send === true && draftOnly !== true) out.push(`${GRAPH}Mail.Send`);
  return out;
}

/** The scopes ANY ONE of which allows `op` at call time (plan §3.6 "Required at call time"), full form. */
export function requiredScopes(provider: AppProvider, op: 'read' | 'write' | 'send'): readonly string[] {
  if (provider === 'google') return op === 'read' ? [`${GOOGLE}gmail.readonly`, `${GOOGLE}gmail.modify`] : [`${GOOGLE}gmail.modify`];
  if (op === 'read') return [`${GRAPH}Mail.Read`, `${GRAPH}Mail.ReadWrite`];
  return op === 'write' ? [`${GRAPH}Mail.ReadWrite`] : [`${GRAPH}Mail.Send`];
}

/** What `scopes` allow (unknown entries are ignored here; checkGranted and the vault refuse them separately). */
export function scopeAbilities(provider: AppProvider, scopes: readonly string[]): ScopeAbilities {
  const have = new Set<string>();
  for (const s of scopes) {
    const n = normalizeScope(provider, s);
    if (n !== null) have.add(n);
  }
  if (provider === 'google') {
    const modify = have.has('gmail.modify');
    return { read: modify || have.has('gmail.readonly'), write: modify, send: modify };
  }
  const rw = have.has('mail.readwrite');
  return { read: rw || have.has('mail.read'), write: rw, send: have.has('mail.send') };
}

/** Whether every entry of `scopes` is in the known universe of `provider` (and the list is a non-empty string array). */
export function scopesKnown(provider: AppProvider, scopes: unknown): scopes is string[] {
  return Array.isArray(scopes) && scopes.length > 0 && scopes.every((s) => typeof s === 'string' && normalizeScope(provider, s) !== null);
}

/**
 * The granted scopes against the requested ones: 'unknown' when any granted scope is outside the known universe
 * (checked first: such a token must never be stored), 'missing' when the grant allows less than the request asked for
 * (granular consent), else 'ok'. Known extras (an earlier consent re-reported) are 'ok'.
 */
export function checkGranted(provider: AppProvider, granted: readonly string[], requested: readonly string[]): GrantCheck {
  if (!Array.isArray(granted) || granted.length === 0) return 'missing';
  if (granted.some((s) => normalizeScope(provider, s) === null)) return 'unknown';
  const need = scopeAbilities(provider, requested);
  const have = scopeAbilities(provider, granted);
  if ((need.read && !have.read) || (need.write && !have.write) || (need.send && !have.send)) return 'missing';
  return 'ok';
}

/** Whether `granted` allows more than `requested` (a known extra: the panel shows a warning). */
export function grantExceeds(provider: AppProvider, granted: readonly string[], requested: readonly string[]): boolean {
  const need = scopeAbilities(provider, requested);
  const have = scopeAbilities(provider, granted);
  return (have.write && !need.write) || (have.send && !need.send);
}

/**
 * `stored` narrowed to what a refresh answer still reports: every MAIL scope the answer no longer lists is dropped, the
 * other entries (openid, offline_access, User.Read…) are kept whatever the answer says (Microsoft may omit them). Null
 * when nothing changes or nothing would remain.
 */
export function narrowedScopes(provider: AppProvider, stored: readonly string[], reported: readonly string[]): string[] | null {
  const now = new Set<string>();
  for (const s of reported) {
    const n = normalizeScope(provider, s);
    if (n !== null) now.add(n);
  }
  // A wider reported scope still covers a narrower stored one (Mail.ReadWrite covers Mail.Read, gmail.modify gmail.readonly).
  if (now.has('mail.readwrite')) now.add('mail.read');
  if (now.has('gmail.modify')) now.add('gmail.readonly');
  const kept = stored.filter((s) => {
    const n = normalizeScope(provider, s);
    return n === null || !MAIL_SCOPES.has(n) || now.has(n);
  });
  if (kept.length === stored.length || kept.length === 0) return null;
  return kept;
}

/** The redirect URI registered with both providers: the gateway's own owner-page callback (no query string). */
export function linkRedirectUri(cfg: Pick<Config, 'origin'>): string {
  return `${cfg.origin}/owner/link/callback`;
}

/** A Microsoft authority the egress accepts in a token path (plan §3.8). */
export const MS_AUTHORITY_RE = /^(common|organizations|consumers|[0-9a-f-]{36}|[a-z0-9.-]{3,253})$/;

/** Where the owner's browser goes to sign in with `app` (plan §3.4). */
export function authorizeUrl(origin: string, app: OAuthApp, o: { state: string; codeChallenge: string; scopes: readonly string[]; loginHint?: string }): string {
  const common: Record<string, string> = {
    client_id: app.clientId, response_type: 'code', redirect_uri: linkRedirectUri({ origin }), scope: o.scopes.join(' '), state: o.state,
    code_challenge: o.codeChallenge, code_challenge_method: 'S256',
  };
  const hint: Record<string, string> = typeof o.loginHint === 'string' && o.loginHint.length > 0 ? { login_hint: o.loginHint } : {};
  if (app.provider === 'microsoft') {
    const q = new URLSearchParams({ ...common, response_mode: 'query', prompt: 'select_account', ...hint });
    return `https://login.microsoftonline.com/${encodeURIComponent(app.authority)}/oauth2/v2.0/authorize?${q.toString()}`;
  }
  // access_type=offline + prompt=consent: Google issues a refresh token only on a consent screen.
  const q = new URLSearchParams({ ...common, access_type: 'offline', prompt: 'consent', include_granted_scopes: 'false', ...hint });
  return `https://accounts.google.com/o/oauth2/v2/auth?${q.toString()}`;
}

/** Microsoft's admin-consent URL for `app` (the tenant of a GUID or domain authority, else `organizations`). */
export function adminConsentUrl(app: OAuthApp): string {
  const tenant = app.authority === 'common' || app.authority === 'consumers' || !MS_AUTHORITY_RE.test(app.authority) ? 'organizations' : app.authority;
  return `https://login.microsoftonline.com/${encodeURIComponent(tenant)}/adminconsent?client_id=${encodeURIComponent(app.clientId)}`;
}

export interface TokenGrant {
  accessToken: string; expiresInSec: number; refreshToken: string | null; scope: string | null;
  /** The id_token of the response. Read ONLY from the authorization-code exchange (identity.ts); never from a refresh. */
  idToken: string | null;
}

const TOKEN_RE = /^[!-~]{8,8192}$/;
const ID_TOKEN_RE = /^[A-Za-z0-9_-]{2,4096}\.[A-Za-z0-9_-]{2,16384}\.[A-Za-z0-9_-]{0,4096}$/;

function parseJson(bytes: Uint8Array): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(new TextDecoder('utf-8').decode(bytes));
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export function relinkHint(p: RestKind): string {
  return `The owner must link the ${PROVIDER_NAMES[p]} account again on the bridge's owner page (Linked work accounts).`;
}

/** The hint of insufficient_scope: the stored sign-in allows less than an enabled switch needs. */
export function signInAgainHint(p: RestKind): string {
  return `The ${PROVIDER_NAMES[p]} sign-in does not allow this. The owner must sign in to the account again on the owner page (Accounts).`;
}

/**
 * The hint of upstream_auth_failed{app_credentials_rejected}: the provider refused the panel APP's client credentials
 * (an expired Microsoft secret, the secret's id pasted instead of its value, a Google client deleted after months
 * unused), so signing the account in again cannot help. grantFailure builds the same text inline (the error scan reads
 * literals and templates); call-context's VAULT_HINTS lists it through this function.
 */
export function appCredentialsHint(p: RestKind): string {
  return `${PROVIDER_NAMES[p]} refused this app's client id or secret. The owner must check the app on the owner page (Provider apps): the secret may have expired, or the wrong value was pasted.`;
}

/** The token endpoint's OAuth errors this module tells apart (closed; the provider's own text is never kept). */
const RELINK_ERRORS: ReadonlySet<string> = new Set(['invalid_grant']);
/** The provider refused the APP's credentials, not the account's grant (S2 fix pass B-2): no sign-in again can fix it. */
const APP_ERRORS: ReadonlySet<string> = new Set(['invalid_client', 'unauthorized_client']);
const CONSENT_ERRORS: ReadonlySet<string> = new Set(['interaction_required', 'consent_required']);

/**
 * Relink-required (the provider refused the grant), app-credentials-rejected (it refused the app's client id or
 * secret), consent required, or a transient failure. Never provider text.
 */
function grantFailure(p: RestKind, res: LinkedHttpResponse, body: Record<string, unknown> | null): BridgeError {
  const err = typeof body?.error === 'string' ? body.error : '';
  if (res.status === 400 || res.status === 401) {
    if (RELINK_ERRORS.has(err)) return new BridgeError('upstream_auth_failed', { reason: 'relink_required', hint: relinkHint(p) });
    if (APP_ERRORS.has(err)) {
      return new BridgeError('upstream_auth_failed', {
        reason: 'app_credentials_rejected',
        hint: `${PROVIDER_NAMES[p]} refused this app's client id or secret. The owner must check the app on the owner page (Provider apps): the secret may have expired, or the wrong value was pasted.`,
      });
    }
    if (CONSENT_ERRORS.has(err)) return new BridgeError('upstream_auth_failed', { reason: 'consent_required', hint: relinkHint(p) });
    return new BridgeError('upstream_auth_failed', { reason: 'token_refused', hint: relinkHint(p) });
  }
  if (res.status === 429) return new BridgeError('rate_limited', { reason: 'linked_token' });
  return new BridgeError('upstream_unavailable', { reason: 'linked_token', hint: `${PROVIDER_NAMES[p]} sign-in is temporarily unavailable; retry later.` });
}

/** The token path of `app` (the egress checks it again). */
export function tokenPath(app: OAuthApp): string {
  return app.provider === 'microsoft' ? `/${app.authority}/oauth2/v2.0/token` : '/token';
}

async function grant(deps: Pick<AppDeps, 'egress'>, app: OAuthApp, form: Record<string, string>, timeoutMs: number): Promise<TokenGrant> {
  const p = KIND_OF[app.provider];
  const res = await deps.egress.linkedFetch({
    target: app.provider === 'microsoft' ? 'ms-token' : 'google-token', path: tokenPath(app), form, timeoutMs, maxResponseBytes: 64 * 1024,
    app: { id: app.id, provider: app.provider, clientId: app.clientId, authority: app.authority },
  });
  const body = parseJson(res.bytes);
  if (res.status !== 200 || body === null) throw grantFailure(p, res, body);
  const accessToken = body.access_token;
  const expiresIn = typeof body.expires_in === 'number' ? body.expires_in : Number(body.expires_in);
  if (typeof accessToken !== 'string' || !TOKEN_RE.test(accessToken) || !Number.isFinite(expiresIn) || expiresIn <= 0) {
    throw new BridgeError('upstream_unavailable', { reason: 'linked_token_malformed' });
  }
  const rt = body.refresh_token;
  const idt = body.id_token;
  return {
    accessToken,
    expiresInSec: Math.min(expiresIn, 24 * 3600),
    refreshToken: typeof rt === 'string' && TOKEN_RE.test(rt) ? rt : null,
    scope: typeof body.scope === 'string' ? body.scope : null,
    idToken: typeof idt === 'string' && ID_TOKEN_RE.test(idt) ? idt : null,
  };
}

/** The authorization-code grant of the sign-in flow (PKCE). Microsoft also gets the requested scopes. */
export function exchangeCode(deps: Pick<AppDeps, 'egress' | 'cfg'>, app: OAuthApp, code: string, codeVerifier: string, scopes: readonly string[],
  timeoutMs: number = LIMITS.linkedRequestMs): Promise<TokenGrant> {
  const form: Record<string, string> = {
    grant_type: 'authorization_code', code, redirect_uri: linkRedirectUri(deps.cfg), code_verifier: codeVerifier,
  };
  if (app.provider === 'microsoft') form.scope = scopes.join(' ');
  return grant(deps, app, form, timeoutMs);
}

/**
 * The `scope` of a Microsoft refresh for a link holding `stored`: offline_access, the mail scopes held (Mail.Read,
 * Mail.ReadWrite, Mail.Send) and User.Read when held, full form. For the read set this is exactly the string sent before
 * S2 ('offline_access https://graph.microsoft.com/Mail.Read https://graph.microsoft.com/User.Read').
 */
export function refreshScope(stored: readonly string[]): string {
  const have = new Set(stored.map((s) => normalizeScope('microsoft', s)).filter((s): s is string => s !== null));
  const out = ['offline_access'];
  if (have.has('mail.read')) out.push(`${GRAPH}Mail.Read`);
  if (have.has('mail.readwrite')) out.push(`${GRAPH}Mail.ReadWrite`);
  if (have.has('mail.send')) out.push(`${GRAPH}Mail.Send`);
  if (have.has('user.read')) out.push(`${GRAPH}User.Read`);
  return out.join(' ');
}

/** A fresh access token from a stored refresh token. Microsoft also returns a new refresh token (rotation). */
export function refreshAccess(deps: Pick<AppDeps, 'egress'>, app: OAuthApp, refreshToken: string, stored: readonly string[], timeoutMs: number): Promise<TokenGrant> {
  const form: Record<string, string> = { grant_type: 'refresh_token', refresh_token: refreshToken };
  if (app.provider === 'microsoft') form.scope = refreshScope(stored);
  return grant(deps, app, form, timeoutMs);
}

/**
 * Revokes `token` (a refresh or access token) at Google (account removal): POST /revoke, form `token` only, no client
 * credentials. True on 200; false on any other answer or failure (the caller reports it; nothing is retried). Never
 * throws, never logs the token.
 */
export async function revokeGoogle(deps: Pick<AppDeps, 'egress'>, app: OAuthApp, token: string, timeoutMs: number = LIMITS.linkedRequestMs): Promise<boolean> {
  if (app.provider !== 'google' || typeof token !== 'string' || !TOKEN_RE.test(token)) return false;
  try {
    const res = await deps.egress.linkedFetch({
      target: 'google-revoke', path: '/revoke', form: { token }, timeoutMs, maxResponseBytes: 16 * 1024,
      app: { id: app.id, provider: app.provider, clientId: app.clientId, authority: app.authority },
    });
    return res.status === 200;
  } catch {
    return false;
  }
}
