// The token vault (GATEWAY-DESIGN §8.6; DESIGN §14.4; S2): authorized API access to one REST mail account (a panel
// account signed in with Google or Microsoft) for one tool call, with the call's ABILITIES.
//
// Every call reads the account's link from the Durable Object's `links` table first (linkGet), so a sign-out or a new
// sign-in takes effect on the next call. The legacy `linked_accounts` table is never read. Before the stored token is
// touched, the link must name the app's provider and carry only scopes of the known universe, and the stored scopes
// must reach the FLOOR of this call: read always; write when the call may write. A send ability the scopes do not
// allow (Microsoft without Mail.Send) is dropped, so the call's send becomes a draft (`abilities` tells the core). The
// call's abilities are passed with every API request to the egress, whose method-and-path table is the outer pin: a
// call that may not write cannot write, whatever the token allows. Switches never change a stored link here.
//
// Tokens: access tokens live only in isolate memory, keyed by account and the link's random linkId. The refresh token
// is opened (link3: pin and refresh token, sealed together) only to refresh. Microsoft rotates refresh tokens: the
// newest one is sealed with the same pin and stored while the same link is current (linkRotate, a compare-and-swap on
// the linkId); a failed write is retried once, and the newest sealed value is also kept in this isolate so a failed
// write never sends an older token again from here. A refresh that reports fewer mail scopes than stored narrows the
// stored scopes (linkScopesSet). Each refresh notes the account's auth health (noteAuthFor: ok, or failed when the
// provider refused the grant or the link no longer opens), which account_info reads as relink_required; when the
// provider refused the panel APP's client credentials (app_credentials_rejected) the note is 'app_rejected' instead,
// read as app_credentials_rejected (signing in again cannot fix it).
//
// Requests: reads keep the one transient retry they always had. POST and PATCH are NEVER retried, except once after a
// 401 (a 401 is answered before processing): refresh, then send again. A write whose outcome is unknown (a timeout or
// network failure, a refused redirect or an answer over the size cap: anything the egress raises after the request went
// out) is outcome_unknown, unless the write is idempotent (PATCH, Gmail modify and trash), where it stays as raised.
// Upstream statuses become BridgeErrors with a provider-specific hint; no upstream text ever leaves this module.
import type { AppDeps, ServiceContext } from '../../core/context';
import type { LinkedBodyType, LinkedHttpResponse } from '../../core/egress';
import { BridgeError } from '../../core/errors';
import { LIMITS } from '../../core/limits';
import { stateCall, type LinkRecord } from '../../core/state';
import {
  KIND_OF, narrowedScopes, parseScopes, PROVIDER_NAMES, refreshAccess, relinkHint, revokeGoogle, scopeAbilities, scopesKnown,
  signInAgainHint, type AppProvider, type OAuthApp, type RestKind, type ScopeAbilities, type TokenGrant,
} from './providers';
import { linkBindingFor, openLink, sealLink, type LinkSealBinding } from './seal';

/** What one call may do at the provider (computed by the core from the call, never from the connector). */
export interface VaultAbilities { write: boolean; send: boolean }

/** One REST mail account as the vault needs it: the panel account id and its app. */
export interface RestVaultAccount { account: string; app: OAuthApp }

/** Options of one raw exchange (RestVault.request). */
export interface RestRequestOptions {
  maxBytes?: number;
  /** Only LOWERS the per-request timeout (the remaining budget, at most LIMITS.linkedRequestMs). */
  timeoutMs?: number;
  /** Default GET. POST and PATCH need the matching ability and a body of the rule's form (the egress checks both). */
  method?: 'GET' | 'POST' | 'PATCH';
  body?: Uint8Array;
  bodyType?: LinkedBodyType;
}

export interface RestVault {
  readonly account: string;
  readonly provider: AppProvider;
  /** The REST kind: the prefix of error reasons and hints (`m365`, `gmail`). */
  readonly kind: RestKind;
  /** The display address recorded at sign-in. */
  readonly address: string;
  /** This call's abilities: the requested ones, with `send` dropped when the stored scopes cannot submit. */
  readonly abilities: VaultAbilities;
  /** What the stored scopes allow (the floor and the panel read it). */
  readonly granted: ScopeAbilities;
  /** GET `path`; the response status is 2xx (anything else is thrown as a BridgeError, statusError). */
  get(path: string, o?: { maxBytes?: number; notFound?: 'throw' | 'null' }): Promise<LinkedHttpResponse | null>;
  /** GET and parse a JSON object. */
  getJson(path: string, o?: { maxBytes?: number }): Promise<Record<string, unknown>>;
  /**
   * The RAW exchange, for the connector HTTP handle of a bearer endpoint and the core's send recipes, which map statuses
   * themselves. GET: the token handling of `get` (cached token, one refresh and resend on 401, one retry of a transient
   * 5xx/429 without Retry-After when the budget allows), and the final response is returned whatever its status.
   * POST/PATCH: one request, one refresh and resend on 401, nothing else; a 2xx is returned, any other status is THROWN
   * as writeStatusError (the whole plan §3.10 table), and an egress failure after dispatch (timeout, network, refused
   * redirect, answer over the cap) is outcome_unknown (as raised for an idempotent write). Egress failures before
   * dispatch, deadline and state failures throw as raised.
   */
  request(path: string, o?: RestRequestOptions): Promise<LinkedHttpResponse>;
}

/**
 * Compatibility name for the callers written before S2 (call-context and handles read `request` only).
 * @deprecated use RestVault.
 */
export type LinkedApi = RestVault;

/** Isolate-local access tokens: `<account>:<linkId>` → the token and its expiry (ms). Account ids contain no ':'. */
const accessCache = new Map<string, { token: string; expiresAt: number }>();
/** Isolate-local newest sealed refresh token per link (a rotation whose store write failed): `<account>:<linkId>` → sealed. */
const newestSealed = new Map<string, string>();
/** Refreshed this long before the provider's expiry. */
const EXPIRY_MARGIN_MS = 120_000;
/** The health fingerprint of OAuth accounts (noteAuthFor): constant, nothing secret-derived. */
export const OAUTH_HEALTH_FINGERPRINT = 'oauth';
/** The log labels of the token endpoints (unchanged from before S2). */
const TOKEN_UPSTREAM: Readonly<Record<RestKind, 'm365-token' | 'google-token'>> = Object.freeze({ m365: 'm365-token', gmail: 'google-token' });

function cacheKey(account: string, linkId: string): string {
  return `${account}:${linkId}`;
}

/** Drops every cached access token of `account` (whatever link it belonged to). */
function forgetAccount(account: string): void {
  const prefix = `${account}:`;
  for (const k of [...accessCache.keys()]) if (k.startsWith(prefix)) accessCache.delete(k);
}

/** Forgets every access token and kept refresh token of this isolate (after a sign-in or sign-out; other isolates re-read the link per call). */
export function forgetAccessTokens(): void {
  accessCache.clear();
  newestSealed.clear();
}

function errName(e: unknown): string {
  return e instanceof Error ? e.constructor.name : typeof e;
}

function retryAfterSec(h: Headers): number | undefined {
  const v = h.get('retry-after');
  if (v === null || !/^\d{1,6}$/.test(v.trim())) return undefined;
  return Math.min(3600, Math.max(1, Number(v.trim())));
}

export function parseJsonObject(bytes: Uint8Array): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(new TextDecoder('utf-8').decode(bytes));
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/**
 * The non-2xx answer of a mail API READ, as a BridgeError (401 is handled by the caller first). Unchanged from before S2
 * for every answer without a body (the kit's linkedStatusError restates exactly that), except (S2 fix pass B-5) a 403
 * whose body is Gmail's usage-limit refusal (rateLimitExceeded, userRateLimitExceeded, dailyLimitExceeded): that is
 * rate_limited{<p>_throttled}, as a 429, not a refusal of access.
 */
export function statusError(p: RestKind, res: LinkedHttpResponse): BridgeError {
  const name = PROVIDER_NAMES[p];
  const s = res.status;
  if (s === 401) return new BridgeError('upstream_auth_failed', { reason: 'linked_auth', hint: relinkHint(p) });
  if (s === 403 && forbiddenKind(res.bytes) !== 'rate') {
    return new BridgeError('upstream_auth_failed', {
      reason: 'linked_forbidden',
      hint: `${name} refused access. The work organization may have blocked this app or API access; the owner must check the app's permissions and link the account again.`,
    });
  }
  if (s === 404 || s === 410) return new BridgeError('not_found');
  if (s === 429 || s === 403) {
    const r = retryAfterSec(res.headers);
    return new BridgeError('rate_limited', { reason: `${p}_throttled`, ...(r !== undefined ? { retryAfterSec: r } : {}) });
  }
  if (s === 400) return new BridgeError('unsupported', { reason: `${p}_rejected`, hint: `${name} rejected the request (for example an id or search it cannot handle).` });
  if (s === 413) return new BridgeError('too_large');
  return new BridgeError('upstream_unavailable', { reason: `${p}_status`, hint: `${name} is temporarily unavailable; retry later.` });
}

/**
 * Whether an egress error was raised AFTER the request went out (S2 fix pass B-4), so a write may have happened: a
 * timeout or network failure, a refused redirect (the answer was a 3xx), or an answer over the size cap
 * (too_large{graph_response | gmail_response}). Everything else the egress raises (a refused path, method or ability, a
 * body too large to send, internal) and the vault's own deadline are raised before anything is sent.
 */
function dispatchedFailure(e: unknown, upstream: 'graph' | 'gmail'): boolean {
  if (!(e instanceof BridgeError)) return false;
  const reason = e.detail.reason;
  if (e.code === 'upstream_unavailable') return reason === 'timeout' || reason === 'network' || reason === 'redirect_rejected';
  return e.code === 'too_large' && reason === `${upstream}_response`;
}

/** Whether a write to `path` is idempotent (a repeat changes nothing more): PATCH, and Gmail modify and trash. */
export function writeIdempotent(method: 'POST' | 'PATCH', path: string): boolean {
  return method === 'PATCH' || /^\/gmail\/v1\/users\/me\/messages\/[0-9a-f]{6,32}\/(?:modify|trash)$/.test(path);
}

/** Gmail's usage-limit reasons in a 403 body (provider facts §12 Errors): throttling, not a refusal of access. */
const GMAIL_RATE_REASONS: readonly string[] = ['rateLimitExceeded', 'userRateLimitExceeded', 'dailyLimitExceeded'];

/**
 * The provider's error code in a 403 body (Graph `error.code`, Gmail `error.errors[].reason`), closed to the ones read:
 * 'denied' Graph ErrorAccessDenied (the token, OR only this folder or item); 'scope' Gmail insufficientPermissions (the
 * token); 'domain' Gmail domainPolicy; 'rate' a Gmail usage limit; else 'other'.
 */
function forbiddenKind(bytes: Uint8Array): 'denied' | 'scope' | 'domain' | 'rate' | 'other' {
  const body = parseJsonObject(bytes);
  const err = body?.error;
  if (err === null || typeof err !== 'object' || Array.isArray(err)) return 'other';
  const e = err as Record<string, unknown>;
  if (e.code === 'ErrorAccessDenied') return 'denied';
  const reasons = Array.isArray(e.errors) ? e.errors.map((x) => (x !== null && typeof x === 'object' ? (x as Record<string, unknown>).reason : undefined)) : [];
  if (reasons.includes('insufficientPermissions')) return 'scope';
  if (reasons.includes('domainPolicy')) return 'domain';
  if (reasons.some((r) => typeof r === 'string' && GMAIL_RATE_REASONS.includes(r))) return 'rate';
  return 'other';
}

/** Whether a write to `path` submits a message (Graph `/messages/{id}/send`, Gmail `/messages/send`): it needs the send scope. */
function sendPath(path: string): boolean {
  return /^\/v1\.0\/me\/messages\/[^/?]+\/send$/.test(path) || path === '/gmail/v1/users/me/messages/send';
}

/**
 * The non-2xx answer of a mail API WRITE (POST or PATCH), as a BridgeError (plan §3.10; extends statusError, no
 * provider text): 400 unsupported{<p>_rejected}; 401 (after the one refresh) upstream_auth_failed{relink_required};
 * 403 ErrorAccessDenied / insufficientPermissions disabled{insufficient_scope}, domainPolicy
 * upstream_auth_failed{admin_blocked}, other upstream_auth_failed{linked_forbidden}; 404/410 not_found; 409/412
 * conflict; 413 too_large; 429 rate_limited{<p>_throttled, or gmail_send_limit on Gmail's send}; anything else
 * upstream_unavailable when the write is idempotent, else outcome_unknown.
 *
 * S2 fix pass B-5: a 403 carrying a Gmail usage limit is rate_limited exactly as a 429; and when `held` (what the STORED
 * sign-in allows) is given and allows this write (send for a send path, else write), a Graph ErrorAccessDenied refuses
 * this one folder or item, not the sign-in: upstream_auth_failed{linked_forbidden} (statusError), without the sign-in
 * again hint. Without `held` the mapping is as before.
 */
export function writeStatusError(p: RestKind, method: 'POST' | 'PATCH', path: string, res: LinkedHttpResponse,
  held?: Pick<ScopeAbilities, 'write' | 'send'>): BridgeError {
  const name = PROVIDER_NAMES[p];
  const s = res.status;
  if (s === 400) return new BridgeError('unsupported', { reason: `${p}_rejected`, hint: `${name} rejected the request (for example an id or search it cannot handle).` });
  if (s === 401) return new BridgeError('upstream_auth_failed', { reason: 'relink_required', hint: relinkHint(p) });
  const k = s === 403 ? forbiddenKind(res.bytes) : null;
  if (s === 403 && k !== 'rate') {
    if (k === 'denied' && held !== undefined && (sendPath(path) ? held.send === true : held.write === true)) return statusError(p, res);
    if (k === 'scope' || k === 'denied') return new BridgeError('disabled', { reason: 'insufficient_scope', hint: signInAgainHint(p) });
    if (k === 'domain') {
      return new BridgeError('upstream_auth_failed', {
        reason: 'admin_blocked', hint: `${name} access is blocked by the organization's administrator; they must allow (trust) this app.`,
      });
    }
    return statusError(p, res);
  }
  if (s === 404 || s === 410) return new BridgeError('not_found');
  if (s === 409 || s === 412) return new BridgeError('conflict');
  if (s === 413) return new BridgeError('too_large');
  if (s === 429 || k === 'rate') {
    const r = retryAfterSec(res.headers);
    const send = p === 'gmail' && path === '/gmail/v1/users/me/messages/send';
    return new BridgeError('rate_limited', { reason: send ? 'gmail_send_limit' : `${p}_throttled`, ...(r !== undefined ? { retryAfterSec: r } : {}) });
  }
  if (writeIdempotent(method, path)) {
    return new BridgeError('upstream_unavailable', { reason: `${p}_status`, hint: `${name} is temporarily unavailable; retry later.` });
  }
  return new BridgeError('outcome_unknown', { reason: `${p}_write_unknown` });
}

function insufficient(p: RestKind): BridgeError {
  return new BridgeError('disabled', { reason: 'insufficient_scope', hint: signInAgainHint(p) });
}

/**
 * Notes the account's auth health (best effort: a failure is logged, never fails the call). 'app_rejected' (the provider
 * refused the panel app's credentials) is refused by a Durable Object still running S1a code during a deploy: that too
 * is only the warn line, and the call keeps its own error.
 */
async function noteHealth(deps: AppDeps, cid: string, account: string, outcome: 'ok' | 'failed' | 'app_rejected', upstream: 'm365-token' | 'google-token'): Promise<void> {
  try {
    await stateCall(deps.state, 'noteAuthFor', account, outcome, OAUTH_HEALTH_FINGERPRINT);
  } catch (e) {
    deps.log.warn('upstream', { cid, upstream, reason: 'health_note_failed', errName: errName(e) });
  }
}

/**
 * Opens the REST account `acct` for one call with `abilities`. Not signed in → disabled{account_not_linked}; a link for
 * another provider than the app's, or one holding a scope outside the known universe → disabled{relink_required}; stored
 * scopes below this call's floor (read always, write when abilities.write) → disabled{insufficient_scope}. A state
 * failure is internal{state_unavailable}. The stored token is not opened before the first request needs it.
 */
export async function openRestVault(deps: AppDeps, sctx: ServiceContext, acct: RestVaultAccount, abilities: VaultAbilities): Promise<RestVault> {
  const { state, log } = deps;
  const cid = sctx.correlationId;
  const app = acct.app;
  const provider = app.provider;
  const p = KIND_OF[provider];
  if (p === undefined) throw new BridgeError('internal');
  const name = PROVIDER_NAMES[p];
  let rec: LinkRecord | null;
  try {
    rec = await state.linkGet(acct.account);
  } catch (e) {
    log.error('internal_error', { cid, reason: 'linked_state', errName: errName(e) });
    throw new BridgeError('internal', { reason: 'state_unavailable' });
  }
  if (rec === null) {
    throw new BridgeError('disabled', {
      reason: 'account_not_linked',
      hint: `The owner has not signed in to this ${name} account yet (owner page, Accounts).`,
    });
  }
  // Fail closed before the stored token is touched: the expected provider, known scopes only, and this call's floor.
  if (rec.provider !== provider || !scopesKnown(provider, rec.scopes)) {
    throw new BridgeError('disabled', { reason: 'relink_required', hint: relinkHint(p) });
  }
  const want: VaultAbilities = { write: abilities?.write === true, send: abilities?.send === true };
  let scopes: string[] = [...rec.scopes];
  let granted = scopeAbilities(provider, scopes);
  const effective = (): VaultAbilities => ({ write: want.write, send: want.send && granted.send });
  const floor = (): void => {
    if (!granted.read || (want.write && !granted.write)) throw insufficient(p);
  };
  floor();
  let current = effective();

  const link = rec;
  const binding: LinkSealBinding = await linkBindingFor(acct.account, app);
  const key = cacheKey(acct.account, link.linkId);
  const upstream = p === 'm365' ? 'graph' : 'gmail';
  const tokenUpstream = TOKEN_UPSTREAM[p];

  function remainingMs(): number {
    const left = sctx.deadlineAt - Date.now();
    if (left <= 500) throw new BridgeError('upstream_unavailable', { reason: 'deadline' });
    return Math.min(LIMITS.linkedRequestMs, left);
  }

  /** The refresh token this call last knew: the newest this isolate kept for the link, else the stored one. */
  let sealedNow = newestSealed.get(key) ?? link.sealed;
  /**
   * The refresh in flight for this call (single-flight). Kept per call, not per isolate: a promise must not be shared
   * between requests in Workers, and the parallel requests that need it (folder listings) all belong to one call.
   */
  let refreshing: Promise<string> | null = null;

  async function storeRotation(sealed: string): Promise<void> {
    for (let attempt = 1; attempt <= 2; attempt++) {
      try {
        if (!(await stateCall(state, 'linkRotate', acct.account, link.linkId, sealed))) {
          log.info('upstream', { cid, upstream: tokenUpstream, reason: 'rotate_superseded' });
          newestSealed.delete(key);
        } else {
          newestSealed.delete(key);
        }
        return;
      } catch (e) {
        if (attempt === 2) log.warn('upstream', { cid, upstream: tokenUpstream, reason: 'rotate_store_failed', errName: errName(e) });
      }
    }
  }

  async function narrow(reported: string | null): Promise<void> {
    const list = parseScopes(reported);
    if (list === null) return;
    const next = narrowedScopes(provider, scopes, list);
    if (next === null) return;
    scopes = next;
    granted = scopeAbilities(provider, scopes);
    try {
      await stateCall(state, 'linkScopesSet', acct.account, link.linkId, next);
      log.info('upstream', { cid, upstream: tokenUpstream, reason: 'scopes_narrowed' });
    } catch (e) {
      log.warn('upstream', { cid, upstream: tokenUpstream, reason: 'scopes_store_failed', errName: errName(e) });
    }
  }

  async function refresh(): Promise<string> {
    forgetAccount(acct.account);
    const opened = await openLink(deps.env, binding, sealedNow);
    if (opened === null) {
      log.warn('upstream', { cid, upstream: tokenUpstream, reason: 'unseal_failed' });
      await noteHealth(deps, cid, acct.account, 'failed', tokenUpstream);
      throw new BridgeError('disabled', { reason: 'relink_required', hint: relinkHint(p) });
    }
    let g: TokenGrant;
    try {
      g = await refreshAccess(deps, app, opened.refreshToken, scopes, remainingMs());
    } catch (e) {
      // The app's own credentials refused (B-2): its own health note, never the sign-in-again one.
      if (e instanceof BridgeError && e.code === 'upstream_auth_failed') {
        await noteHealth(deps, cid, acct.account, e.detail.reason === 'app_credentials_rejected' ? 'app_rejected' : 'failed', tokenUpstream);
      }
      throw e;
    }
    if (g.refreshToken !== null && g.refreshToken !== opened.refreshToken) {
      // Rotation (Microsoft): keep the newest refresh token, with the same pin, but never resurrect a link removed meanwhile.
      try {
        const sealed = await sealLink(deps.env, binding, { pin: opened.pin, refreshToken: g.refreshToken });
        sealedNow = sealed;
        newestSealed.set(key, sealed);
        await storeRotation(sealed);
      } catch (e) {
        log.warn('upstream', { cid, upstream: tokenUpstream, reason: 'rotate_store_failed', errName: errName(e) });
      }
    }
    await narrow(g.scope);
    accessCache.set(key, { token: g.accessToken, expiresAt: Date.now() + g.expiresInSec * 1000 });
    log.info('upstream', { cid, upstream: tokenUpstream, reason: 'refreshed' });
    await noteHealth(deps, cid, acct.account, 'ok', tokenUpstream);
    // The floor again: a narrowed grant may no longer allow this call.
    floor();
    current = effective();
    return g.accessToken;
  }

  /**
   * A usable access token: the cached one unless it is the one that just failed (`failed`), else a refresh. Concurrent
   * requests of this call share one refresh, so a rotating provider never sees a refresh token that a sibling request
   * has just superseded.
   */
  async function accessToken(failed: string | null): Promise<string> {
    const cached = accessCache.get(key);
    if (cached !== undefined && cached.token !== failed && cached.expiresAt - EXPIRY_MARGIN_MS > Date.now()) {
      return cached.token;
    }
    if (refreshing === null) refreshing = refresh().finally(() => { refreshing = null; });
    return refreshing;
  }

  async function fetchOnce(path: string, token: string, maxBytes: number): Promise<LinkedHttpResponse> {
    return deps.egress.linkedFetch({ target: upstream, path, bearer: token, timeoutMs: remainingMs(), maxResponseBytes: maxBytes, abilities: current });
  }

  async function get(path: string, o: { maxBytes?: number; notFound?: 'throw' | 'null' } = {}): Promise<LinkedHttpResponse | null> {
    const maxBytes = o.maxBytes ?? LIMITS.linkedJsonMaxBytes;
    let res: LinkedHttpResponse;
    try {
      let token = await accessToken(null);
      res = await fetchOnce(path, token, maxBytes);
      // A 401 with a cached token: the token may have been revoked or expired early. Refresh once and retry.
      if (res.status === 401) {
        token = await accessToken(token);
        res = await fetchOnce(path, token, maxBytes);
      }
      // One retry of a transient failure, when the budget allows (reads only, so a retry is always safe).
      if ((res.status >= 500 || res.status === 429) && sctx.deadlineAt - Date.now() > 5_000 && retryAfterSec(res.headers) === undefined) {
        await new Promise((r) => setTimeout(r, 300));
        res = await fetchOnce(path, await accessToken(null), maxBytes);
      }
    } catch (e) {
      if (e instanceof BridgeError) throw e;
      log.error('internal_error', { cid, reason: `${upstream}_get`, errName: errName(e) });
      throw new BridgeError('internal');
    }
    if (res.status >= 200 && res.status < 300) return res;
    if (res.status === 401) accessCache.delete(key);
    if ((res.status === 404 || res.status === 410) && o.notFound === 'null') return null;
    log.warn('upstream', { cid, upstream, reason: 'status', status: res.status });
    throw statusError(p, res);
  }

  async function getJson(path: string, o: { maxBytes?: number } = {}): Promise<Record<string, unknown>> {
    const res = await get(path, { ...o, notFound: 'throw' });
    const body = res === null ? null : parseJsonObject(res.bytes);
    if (body === null) throw new BridgeError('upstream_unavailable', { reason: `${upstream}_malformed` });
    return body;
  }

  /**
   * The raw exchange (RestVault.request). The GET branch is deliberately a copy of `get`'s exchange rather than a
   * refactor of it, so `get` stays byte-for-byte what the equivalence recording pins.
   */
  async function request(path: string, o: RestRequestOptions = {}): Promise<LinkedHttpResponse> {
    const maxBytes = o.maxBytes ?? LIMITS.linkedJsonMaxBytes;
    const cap = o.timeoutMs;
    if (cap !== undefined && (typeof cap !== 'number' || !Number.isFinite(cap) || cap <= 0)) throw new BridgeError('internal');
    const method = o.method ?? 'GET';
    if (method !== 'GET' && method !== 'POST' && method !== 'PATCH') throw new BridgeError('internal');
    const timeout = (): number => (cap === undefined ? remainingMs() : Math.min(remainingMs(), cap));
    if (method === 'GET') {
      if (o.body !== undefined || o.bodyType !== undefined) throw new BridgeError('internal');
      const once = (token: string): Promise<LinkedHttpResponse> => deps.egress.linkedFetch({
        target: upstream, path, bearer: token, timeoutMs: timeout(), maxResponseBytes: maxBytes, abilities: current,
      });
      let res: LinkedHttpResponse;
      try {
        let token = await accessToken(null);
        res = await once(token);
        if (res.status === 401) {
          token = await accessToken(token);
          res = await once(token);
        }
        if ((res.status >= 500 || res.status === 429) && sctx.deadlineAt - Date.now() > 5_000 && retryAfterSec(res.headers) === undefined) {
          await new Promise((r) => setTimeout(r, 300));
          res = await once(await accessToken(null));
        }
      } catch (e) {
        if (e instanceof BridgeError) throw e;
        log.error('internal_error', { cid, reason: `${upstream}_get`, errName: errName(e) });
        throw new BridgeError('internal');
      }
      if (res.status === 401) accessCache.delete(key);
      return res;
    }
    // POST / PATCH: one request; once more only after a 401 (answered before processing). Never after a 5xx, a 429, a
    // timeout or a network failure.
    const idempotent = writeIdempotent(method, path);
    const once = async (token: string): Promise<LinkedHttpResponse> => {
      // Computed before the request: a spent budget (upstream_unavailable{deadline}) is a failure before dispatch.
      const timeoutMs = timeout();
      try {
        return await deps.egress.linkedFetch({
          target: upstream, path, method, bearer: token, timeoutMs, maxResponseBytes: maxBytes, abilities: current,
          ...(o.body !== undefined ? { body: o.body } : {}), ...(o.bodyType !== undefined ? { bodyType: o.bodyType } : {}),
        });
      } catch (e) {
        if (dispatchedFailure(e, upstream)) {
          log.warn('upstream', { cid, upstream, reason: idempotent ? 'write_unavailable' : 'write_unknown' });
          if (idempotent) throw e;
          throw new BridgeError('outcome_unknown', { reason: `${p}_write_unknown` });
        }
        throw e;
      }
    };
    let res: LinkedHttpResponse;
    try {
      let token = await accessToken(null);
      res = await once(token);
      if (res.status === 401) {
        token = await accessToken(token);
        res = await once(token);
      }
    } catch (e) {
      if (e instanceof BridgeError) throw e;
      log.error('internal_error', { cid, reason: `${upstream}_write`, errName: errName(e) });
      throw new BridgeError('internal');
    }
    if (res.status >= 200 && res.status < 300) return res;
    if (res.status === 401) accessCache.delete(key);
    log.warn('upstream', { cid, upstream, reason: 'write_status', status: res.status });
    // What the stored sign-in allows: a Graph ErrorAccessDenied on a write it does allow refuses one folder or item (B-5).
    throw writeStatusError(p, method, path, res, granted);
  }

  return {
    account: acct.account, provider, kind: p, address: link.address,
    get abilities(): VaultAbilities { return { ...current }; },
    get granted(): ScopeAbilities { return { ...granted }; },
    get, getJson, request,
  };
}

/**
 * Signs `account` out at Google (account removal, called by the panel): opens the stored link with `app` and revokes its
 * refresh token. 'none' when nothing is stored; 'unsupported' for Microsoft (no revocation endpoint: the panel links
 * the provider's own page); 'unopenable' when the link does not open with this app; 'failed' when Google did not answer
 * 200, or a stored link could not be read; 'shared' (S2 fix pass B-3) when one of `others` (the panel's other accounts,
 * each with its own app) holds a Google link that opens with its own binding and carries the SAME identity pin: Google
 * revokes the user's whole grant to the project, so revoking here would sign that other account out too; nothing is
 * sent. Another account whose link does not open (or is not Google's) does not count as shared. Never deletes the row
 * (the caller purges it), never throws, never logs the token.
 */
export async function revokeStoredLink(deps: AppDeps, account: string, app: OAuthApp,
  others: readonly { account: string; app: OAuthApp }[]): Promise<'revoked' | 'none' | 'unsupported' | 'unopenable' | 'failed' | 'shared'> {
  if (app.provider !== 'google') return 'unsupported';
  let rec: LinkRecord | null;
  try {
    rec = await deps.state.linkGet(account);
  } catch {
    return 'failed';
  }
  if (rec === null) return 'none';
  if (rec.provider !== 'google') return 'unopenable';
  const opened = await openLink(deps.env, await linkBindingFor(account, app), rec.sealed).catch(() => null);
  if (opened === null) return 'unopenable';
  for (const other of Array.isArray(others) ? others : []) {
    if (other === null || typeof other !== 'object' || other.account === account || other.app?.provider !== 'google') continue;
    let theirs: LinkRecord | null;
    try {
      theirs = await deps.state.linkGet(other.account);
    } catch {
      return 'failed';   // cannot tell: never revoke a grant another account may hold
    }
    if (theirs === null || theirs.provider !== 'google') continue;
    const sealed = theirs.sealed;
    const them = await (async () => openLink(deps.env, await linkBindingFor(other.account, other.app), sealed))().catch(() => null);
    if (them !== null && them.pin === opened.pin) return 'shared';
  }
  return (await revokeGoogle(deps, app, opened.refreshToken)) ? 'revoked' : 'failed';
}
