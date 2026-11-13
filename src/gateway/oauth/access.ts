// The token vault (GATEWAY-DESIGN §8.6; DESIGN §14.4; moved from src/linked/access.ts in P4b and keyed by ACCOUNT):
// authorized, read-only API access to one linked work account for one tool call.
//
// Every call reads the account's link from the Durable Object's `links` table first (linkGet), so an unlink or a
// re-link takes effect on the next call. The legacy `linked_accounts` table is never read (SEC-112): an account with
// only a legacy row is simply not linked. Before a link is used, it must name the expected provider, the configured
// address, and only scopes within today's read-only allowlist; anything else fails closed with
// disabled{relink_required} and the stored token is never opened. Access tokens are kept only in isolate memory, keyed
// by account and the link's random linkId; a refresh token is opened (unsealed) only to refresh, and a rotated one is
// sealed and stored again only while the same link is current (linkRotate, a compare-and-swap on the linkId). Upstream
// status codes become BridgeErrors with a provider-specific hint; no upstream text ever leaves this module.
//
// No link is ever WRITTEN here except by rotating the current one (linking itself is switched off until a later
// update; see src/auth/link-account.ts).
import type { Config, LinkedProvider } from '../../core/config';
import type { AppDeps, ServiceContext } from '../../core/context';
import type { LinkedHttpResponse } from '../../core/egress';
import { BridgeError } from '../../core/errors';
import { LIMITS } from '../../core/limits';
import { LINK_PROVIDER_OF, PROVIDER_NAMES, refreshAccess, relinkHint, storedScopesAllowed } from './providers';
import { openToken, sealToken, type SealBinding } from './seal';

/** Isolate-local access tokens: `<account>:<linkId>` → the token and its expiry (ms). Account ids contain no ':'. */
const accessCache = new Map<string, { token: string; expiresAt: number }>();
/** Refreshed this long before the provider's expiry. */
const EXPIRY_MARGIN_MS = 120_000;

function cacheKey(account: string, linkId: string): string {
  return `${account}:${linkId}`;
}

/** Drops every cached access token of `account` (whatever link it belonged to). */
function forgetAccount(account: string): void {
  const prefix = `${account}:`;
  for (const k of [...accessCache.keys()]) if (k.startsWith(prefix)) accessCache.delete(k);
}

/** Forgets every access token cached in this isolate (after an unlink or re-link; other isolates re-check the link per call). */
export function forgetAccessTokens(): void {
  accessCache.clear();
}

/** One linked work account as the vault needs it: the config account id, its kind (m365 or gmail) and its configured address. */
export interface VaultAccount { account: string; kind: LinkedProvider; address: string }

/**
 * The vault account of today's linked work account `p` (the synthesized account id is the kind itself: `m365`,
 * `gmail`). Not configured → disabled (no reason, as before).
 */
export function linkedAccountFor(cfg: Pick<Config, 'linked'>, p: LinkedProvider): VaultAccount {
  const a = cfg.linked[p];
  if (a === null) throw new BridgeError('disabled');
  return { account: p, kind: p, address: a.address };
}

export interface LinkedApi {
  provider: LinkedProvider;
  address: string;
  /** GET `path` on the provider's API; the response status is 2xx (anything else is thrown as a BridgeError). */
  get(path: string, o?: { maxBytes?: number; notFound?: 'throw' | 'null' }): Promise<LinkedHttpResponse | null>;
  /** GET and parse a JSON object. */
  getJson(path: string, o?: { maxBytes?: number }): Promise<Record<string, unknown>>;
  /**
   * P4c (GATEWAY-P4c plan §4): the RAW exchange behind `get`, for the connector HTTP handle of a bearer endpoint, which
   * maps statuses itself through the kit. The same token handling as `get` (cached token, one refresh and retry on 401,
   * one retry of a transient 5xx/429 without Retry-After when the budget allows), the same host pin and path rules (the
   * egress), the same response cap semantics (`maxBytes`, default LIMITS.linkedJsonMaxBytes; over it → too_large), but it
   * never throws on an HTTP status: the final response is returned whatever its status. A 401 that survives the refresh
   * still drops the cached token, as `get` does. `timeoutMs` only LOWERS the per-request timeout `get` uses (the remaining
   * budget, at most LIMITS.linkedRequestMs). Egress, deadline and state failures still throw, exactly as in `get`.
   */
  request(path: string, o?: { maxBytes?: number; timeoutMs?: number }): Promise<LinkedHttpResponse>;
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

/** The non-2xx answer of a mail API, as a BridgeError (401 is handled by the caller first). */
export function statusError(p: LinkedProvider, res: LinkedHttpResponse): BridgeError {
  const name = PROVIDER_NAMES[p];
  const s = res.status;
  if (s === 401) return new BridgeError('upstream_auth_failed', { reason: 'linked_auth', hint: relinkHint(p) });
  if (s === 403) {
    return new BridgeError('upstream_auth_failed', {
      reason: 'linked_forbidden',
      hint: `${name} refused access. The work organization may have blocked this app or API access; the owner must check the app's permissions and link the account again.`,
    });
  }
  if (s === 404 || s === 410) return new BridgeError('not_found');
  if (s === 429) {
    const r = retryAfterSec(res.headers);
    return new BridgeError('rate_limited', { reason: `${p}_throttled`, ...(r !== undefined ? { retryAfterSec: r } : {}) });
  }
  if (s === 400) return new BridgeError('unsupported', { reason: `${p}_rejected`, hint: `${name} rejected the request (for example an id or search it cannot handle).` });
  if (s === 413) return new BridgeError('too_large');
  return new BridgeError('upstream_unavailable', { reason: `${p}_status`, hint: `${name} is temporarily unavailable; retry later.` });
}

/**
 * Opens the linked account `acct` for one call. Not linked → disabled{account_not_linked}; a link for another provider
 * or address than the configured one (the variable changed since), one recorded with more than today's read-only
 * scopes, or one unreadable with the current key → disabled{relink_required}.
 */
export async function openVault(deps: AppDeps, sctx: ServiceContext, acct: VaultAccount): Promise<LinkedApi> {
  const { state, log } = deps;
  const cid = sctx.correlationId;
  const p = acct.kind;
  const name = PROVIDER_NAMES[p];
  let rec;
  try {
    rec = await state.linkGet(acct.account);
  } catch (e) {
    log.error('internal_error', { cid, reason: 'linked_state', errName: errName(e) });
    throw new BridgeError('internal', { reason: 'state_unavailable' });
  }
  if (rec === null) {
    throw new BridgeError('disabled', {
      reason: 'account_not_linked',
      hint: `The owner has not linked the ${name} account yet (owner page, Linked work accounts).`,
    });
  }
  // Fail closed before the stored token is touched: the link must be the expected provider's, for the configured
  // address, and carry only read-only scopes.
  if (rec.provider !== LINK_PROVIDER_OF[p] || rec.address !== acct.address || !storedScopesAllowed(p, rec.scopes)) {
    throw new BridgeError('disabled', { reason: 'relink_required', hint: relinkHint(p) });
  }
  const link = rec;
  const binding: SealBinding = { account: acct.account, provider: link.provider, address: link.address };
  const key = cacheKey(acct.account, link.linkId);
  const upstream = p === 'm365' ? 'graph' : 'gmail';
  const tokenUpstream = p === 'm365' ? 'm365-token' : 'google-token';

  function remainingMs(): number {
    const left = sctx.deadlineAt - Date.now();
    if (left <= 500) throw new BridgeError('upstream_unavailable', { reason: 'deadline' });
    return Math.min(LIMITS.linkedRequestMs, left);
  }

  /** The refresh token this call last knew: the stored one, then whatever a rotation replaced it with. */
  let sealedNow = link.sealed;
  /**
   * The refresh in flight for this call (single-flight). Kept per call, not per isolate: a promise must not be shared
   * between requests in Workers, and the parallel requests that need it (folder listings) all belong to one call.
   */
  let refreshing: Promise<string> | null = null;

  async function refresh(): Promise<string> {
    forgetAccount(acct.account);
    const refreshToken = await openToken(deps.env, binding, sealedNow);
    if (refreshToken === null) {
      log.warn('upstream', { cid, upstream: tokenUpstream, reason: 'unseal_failed' });
      throw new BridgeError('disabled', { reason: 'relink_required', hint: relinkHint(p) });
    }
    const g = await refreshAccess(deps, p, refreshToken, remainingMs());
    if (g.refreshToken !== null && g.refreshToken !== refreshToken) {
      // Rotation (Microsoft): keep the newest refresh token, but never resurrect a link removed meanwhile.
      try {
        const sealed = await sealToken(deps.env, binding, g.refreshToken);
        sealedNow = sealed;
        if (!(await state.linkRotate(acct.account, link.linkId, sealed))) log.info('upstream', { cid, upstream: tokenUpstream, reason: 'rotate_superseded' });
      } catch (e) {
        log.warn('upstream', { cid, upstream: tokenUpstream, reason: 'rotate_store_failed', errName: errName(e) });
      }
    }
    accessCache.set(key, { token: g.accessToken, expiresAt: Date.now() + g.expiresInSec * 1000 });
    log.info('upstream', { cid, upstream: tokenUpstream, reason: 'refreshed' });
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
    return deps.egress.linkedFetch({ target: upstream, path, bearer: token, timeoutMs: remainingMs(), maxResponseBytes: maxBytes });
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
   * The raw exchange (LinkedApi.request). Deliberately a copy of `get`'s exchange rather than a refactor of it, so `get`
   * stays byte-for-byte what the equivalence recording pins; the two differ only after the exchange (no status mapping,
   * no `upstream status` log line, which belongs to whoever maps the status) and in the optional timeout cap.
   */
  async function request(path: string, o: { maxBytes?: number; timeoutMs?: number } = {}): Promise<LinkedHttpResponse> {
    const maxBytes = o.maxBytes ?? LIMITS.linkedJsonMaxBytes;
    const cap = o.timeoutMs;
    if (cap !== undefined && (typeof cap !== 'number' || !Number.isFinite(cap) || cap <= 0)) throw new BridgeError('internal');
    const once = (token: string): Promise<LinkedHttpResponse> => deps.egress.linkedFetch({
      target: upstream, path, bearer: token, timeoutMs: cap === undefined ? remainingMs() : Math.min(remainingMs(), cap), maxResponseBytes: maxBytes,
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

  return { provider: p, address: link.address, get, getJson, request };
}
