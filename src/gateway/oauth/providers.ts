// OAuth 2.0 with the two work providers (DESIGN §14.3; GATEWAY-DESIGN §8.6, moved from src/linked/oauth.ts in P4b): the
// authorization URL the owner's browser is sent to, the authorization-code and refresh-token grants (through
// egress.linkedFetch, which adds the client credentials), the granted-scope check and the stored-scope check, the
// identity check that pins a link to the configured work address, and the provider names of the `links` table.
import { normalizeAddress } from '../../core/address';
import type { Config, LinkedProvider } from '../../core/config';
import type { AppDeps } from '../../core/context';
import type { LinkedHttpResponse } from '../../core/egress';
import { BridgeError } from '../../core/errors';
import { LIMITS } from '../../core/limits';
import type { LinkProvider } from '../../core/state';

/** Least privilege: read mail, read the signed-in user's own profile (for the identity check), and a refresh token. */
export const LINKED_SCOPES: Readonly<Record<LinkedProvider, string>> = Object.freeze({
  m365: 'offline_access https://graph.microsoft.com/Mail.Read https://graph.microsoft.com/User.Read',
  gmail: 'https://www.googleapis.com/auth/gmail.readonly',
});

/**
 * Scopes a granted token may carry, normalized (lowercase, Graph resource prefix removed). A token with anything more
 * (an app registration with extra API permissions, say) is refused at link time: a stored refresh token must never be
 * able to write, send or delete, whatever the code that uses it does.
 */
const ALLOWED_SCOPES: Readonly<Record<LinkedProvider, ReadonlySet<string>>> = Object.freeze({
  m365: new Set(['mail.read', 'user.read', 'offline_access', 'openid', 'profile', 'email']),
  gmail: new Set(['https://www.googleapis.com/auth/gmail.readonly']),
});
const REQUIRED_SCOPE: Readonly<Record<LinkedProvider, string>> = Object.freeze({
  m365: 'mail.read', gmail: 'https://www.googleapis.com/auth/gmail.readonly',
});

export const PROVIDER_NAMES: Readonly<Record<LinkedProvider, string>> = Object.freeze({ m365: 'Microsoft 365', gmail: 'Gmail' });

/** The provider a `links` row names for each kind of work account (the config schema's OAuth providers). */
export const LINK_PROVIDER_OF: Readonly<Record<LinkedProvider, LinkProvider>> = Object.freeze({ m365: 'microsoft', gmail: 'google' });

/** The redirect URI registered with both providers: the bridge's own owner-page callback. */
export function linkRedirectUri(cfg: Pick<Config, 'origin'>): string {
  return `${cfg.origin}/owner/link/callback`;
}

/** Where the owner's browser goes to sign in to the work account. Null when the provider is not configured. */
export function authorizeUrl(cfg: Pick<Config, 'origin' | 'linked'>, p: LinkedProvider, o: { state: string; codeChallenge: string }): string | null {
  const common = {
    response_type: 'code', redirect_uri: linkRedirectUri(cfg), scope: LINKED_SCOPES[p], state: o.state,
    code_challenge: o.codeChallenge, code_challenge_method: 'S256',
  };
  if (p === 'm365') {
    const a = cfg.linked.m365;
    if (a === null) return null;
    const q = new URLSearchParams({ client_id: a.clientId, ...common, response_mode: 'query', login_hint: a.address, prompt: 'select_account' });
    return `https://login.microsoftonline.com/${encodeURIComponent(a.tenant)}/oauth2/v2.0/authorize?${q.toString()}`;
  }
  const a = cfg.linked.gmail;
  if (a === null) return null;
  // access_type=offline + prompt=consent: Google issues a refresh token only on a consent screen.
  const q = new URLSearchParams({
    client_id: a.clientId, ...common, access_type: 'offline', prompt: 'consent', include_granted_scopes: 'false', login_hint: a.address,
  });
  return `https://accounts.google.com/o/oauth2/v2/auth?${q.toString()}`;
}

/** A scope as the allowlists hold it: lowercase, without the Graph resource prefix (by URL or by application id). */
function normalizeScope(s: string): string {
  return s.toLowerCase().replace(/^https:\/\/graph\.microsoft\.com\//, '').replace(/^00000003-0000-0000-c000-000000000000\//, '');
}

/** 'ok', or why the granted scopes are unacceptable. */
export function checkScopes(p: LinkedProvider, granted: unknown): 'ok' | 'missing' | 'excess' {
  if (typeof granted !== 'string' || granted.trim() === '') return 'missing';
  const scopes = granted.trim().split(/\s+/).map(normalizeScope);
  if (scopes.some((s) => !ALLOWED_SCOPES[p].has(s))) return 'excess';
  return scopes.includes(REQUIRED_SCOPE[p]) ? 'ok' : 'missing';
}

/**
 * Whether the scopes stored with a link are all within today's read-only allowlist for `p` (the vault checks this on
 * every use, so a link recorded with more than read access is never used, whatever wrote it). Not empty, all strings.
 */
export function storedScopesAllowed(p: LinkedProvider, scopes: unknown): boolean {
  if (!Array.isArray(scopes) || scopes.length === 0) return false;
  return scopes.every((s) => typeof s === 'string' && s.length > 0 && ALLOWED_SCOPES[p].has(normalizeScope(s)));
}

export interface TokenGrant { accessToken: string; expiresInSec: number; refreshToken: string | null; scope: string | null }

const TOKEN_RE = /^[!-~]{8,8192}$/;

function tokenTarget(p: LinkedProvider): { target: 'm365-token' | 'google-token'; path: (cfg: Config) => string } {
  return p === 'm365'
    ? { target: 'm365-token', path: (cfg) => `/${cfg.linked.m365?.tenant ?? 'invalid'}/oauth2/v2.0/token` }
    : { target: 'google-token', path: () => '/token' };
}

function parseJson(bytes: Uint8Array): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(new TextDecoder('utf-8').decode(bytes));
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** Relink-required (the provider refused the grant) vs. a transient failure. Never carries provider text. */
function grantFailure(p: LinkedProvider, res: LinkedHttpResponse, body: Record<string, unknown> | null): BridgeError {
  const err = typeof body?.error === 'string' ? body.error : '';
  if (res.status === 400 || res.status === 401) {
    if (err === 'invalid_grant' || err === 'invalid_client' || err === 'unauthorized_client' || err === 'interaction_required') {
      return new BridgeError('upstream_auth_failed', { reason: 'relink_required', hint: relinkHint(p) });
    }
    return new BridgeError('upstream_auth_failed', { reason: 'token_refused', hint: relinkHint(p) });
  }
  if (res.status === 429) return new BridgeError('rate_limited', { reason: 'linked_token' });
  return new BridgeError('upstream_unavailable', { reason: 'linked_token', hint: `${PROVIDER_NAMES[p]} sign-in is temporarily unavailable; retry later.` });
}

export function relinkHint(p: LinkedProvider): string {
  return `The owner must link the ${PROVIDER_NAMES[p]} account again on the bridge's owner page (Linked work accounts).`;
}

async function grant(deps: AppDeps, p: LinkedProvider, form: Record<string, string>, timeoutMs: number): Promise<TokenGrant> {
  const t = tokenTarget(p);
  const res = await deps.egress.linkedFetch({
    target: t.target, path: t.path(deps.cfg), form, timeoutMs, maxResponseBytes: 64 * 1024,
  });
  const body = parseJson(res.bytes);
  if (res.status !== 200 || body === null) throw grantFailure(p, res, body);
  const accessToken = body.access_token;
  const expiresIn = typeof body.expires_in === 'number' ? body.expires_in : Number(body.expires_in);
  if (typeof accessToken !== 'string' || !TOKEN_RE.test(accessToken) || !Number.isFinite(expiresIn) || expiresIn <= 0) {
    throw new BridgeError('upstream_unavailable', { reason: 'linked_token_malformed' });
  }
  const rt = body.refresh_token;
  return {
    accessToken,
    expiresInSec: Math.min(expiresIn, 24 * 3600),
    refreshToken: typeof rt === 'string' && TOKEN_RE.test(rt) ? rt : null,
    scope: typeof body.scope === 'string' ? body.scope : null,
  };
}

/** The authorization-code grant of the linking flow (PKCE). */
export function exchangeCode(deps: AppDeps, p: LinkedProvider, code: string, codeVerifier: string, timeoutMs = LIMITS.linkedRequestMs): Promise<TokenGrant> {
  const form: Record<string, string> = {
    grant_type: 'authorization_code', code, redirect_uri: linkRedirectUri(deps.cfg), code_verifier: codeVerifier,
  };
  if (p === 'm365') form.scope = LINKED_SCOPES.m365;
  return grant(deps, p, form, timeoutMs);
}

/** A fresh access token from the stored refresh token. Microsoft also returns a new refresh token (rotation). */
export function refreshAccess(deps: AppDeps, p: LinkedProvider, refreshToken: string, timeoutMs: number): Promise<TokenGrant> {
  const form: Record<string, string> = { grant_type: 'refresh_token', refresh_token: refreshToken };
  if (p === 'm365') form.scope = LINKED_SCOPES.m365;
  return grant(deps, p, form, timeoutMs);
}

/**
 * The address of the account the token belongs to (Graph /me: mail, else userPrincipalName; Gmail profile:
 * emailAddress), normalized; null when it cannot be read.
 */
export async function tokenIdentity(deps: AppDeps, p: LinkedProvider, accessToken: string, timeoutMs = LIMITS.linkedRequestMs): Promise<string[]> {
  const res = p === 'm365'
    ? await deps.egress.linkedFetch({ target: 'graph', path: '/v1.0/me?$select=mail,userPrincipalName', bearer: accessToken, timeoutMs, maxResponseBytes: 64 * 1024 })
    : await deps.egress.linkedFetch({ target: 'gmail', path: '/gmail/v1/users/me/profile', bearer: accessToken, timeoutMs, maxResponseBytes: 64 * 1024 });
  if (res.status !== 200) return [];
  const body = parseJson(res.bytes);
  if (body === null) return [];
  const raw = p === 'm365' ? [body.mail, body.userPrincipalName] : [body.emailAddress];
  return raw.filter((v): v is string => typeof v === 'string').map((v) => normalizeAddress(v)).filter((v): v is string => v !== null);
}
