// Authorized, read-only API access to one linked work account for one tool call (DESIGN §14.4).
//
// Every call reads the link from the Durable Object first, so an unlink (or a re-link) takes effect on the next call.
// Access tokens are kept only in isolate memory, keyed by the link's random linkId; a refresh token is opened (unsealed)
// only to refresh, and a rotated one is sealed and stored again only while the same link is current. Upstream status
// codes become BridgeErrors with a provider-specific hint; no upstream text ever leaves this module.
import type { LinkedProvider } from '../core/config';
import type { AppDeps, ServiceContext } from '../core/context';
import type { LinkedHttpResponse } from '../core/egress';
import { BridgeError } from '../core/errors';
import { LIMITS } from '../core/limits';
import { PROVIDER_NAMES, refreshAccess, relinkHint } from './oauth';
import { openToken, sealToken } from './seal';

/** Isolate-local access tokens: provider → the link they belong to, the token, and its expiry (ms). */
const accessCache = new Map<LinkedProvider, { linkId: string; token: string; expiresAt: number }>();
/** Refreshed this long before the provider's expiry. */
const EXPIRY_MARGIN_MS = 120_000;

/** Forgets every access token cached in this isolate (after an unlink or re-link; other isolates re-check the link per call). */
export function forgetLinkedAccessTokens(): void {
  accessCache.clear();
}

export interface LinkedApi {
  provider: LinkedProvider;
  address: string;
  /** GET `path` on the provider's API; the response status is 2xx (anything else is thrown as a BridgeError). */
  get(path: string, o?: { maxBytes?: number; notFound?: 'throw' | 'null' }): Promise<LinkedHttpResponse | null>;
  /** GET and parse a JSON object. */
  getJson(path: string, o?: { maxBytes?: number }): Promise<Record<string, unknown>>;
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
 * Opens the linked account for one call. Not linked → disabled{account_not_linked}; linked to another address than
 * the configured one (the variable changed since) or unreadable with the current key → disabled{relink_required}.
 */
export async function openLinkedApi(deps: AppDeps, sctx: ServiceContext, p: LinkedProvider): Promise<LinkedApi> {
  const { cfg, state, log } = deps;
  const cid = sctx.correlationId;
  const account = cfg.linked[p];
  if (account === null) throw new BridgeError('disabled');
  const name = PROVIDER_NAMES[p];
  let rec;
  try {
    rec = await state.linkedGet(p);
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
  if (rec.address !== account.address) throw new BridgeError('disabled', { reason: 'relink_required', hint: relinkHint(p) });
  const link = rec;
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
    accessCache.delete(p);
    const refreshToken = await openToken(deps.env, p, link.address, sealedNow);
    if (refreshToken === null) {
      log.warn('upstream', { cid, upstream: tokenUpstream, reason: 'unseal_failed' });
      throw new BridgeError('disabled', { reason: 'relink_required', hint: relinkHint(p) });
    }
    const g = await refreshAccess(deps, p, refreshToken, remainingMs());
    if (g.refreshToken !== null && g.refreshToken !== refreshToken) {
      // Rotation (Microsoft): keep the newest refresh token, but never resurrect a link removed meanwhile.
      try {
        const sealed = await sealToken(deps.env, p, link.address, g.refreshToken);
        sealedNow = sealed;
        if (!(await state.linkedRotate(p, link.linkId, sealed))) log.info('upstream', { cid, upstream: tokenUpstream, reason: 'rotate_superseded' });
      } catch (e) {
        log.warn('upstream', { cid, upstream: tokenUpstream, reason: 'rotate_store_failed', errName: errName(e) });
      }
    }
    accessCache.set(p, { linkId: link.linkId, token: g.accessToken, expiresAt: Date.now() + g.expiresInSec * 1000 });
    log.info('upstream', { cid, upstream: tokenUpstream, reason: 'refreshed' });
    return g.accessToken;
  }

  /**
   * A usable access token: the cached one unless it is the one that just failed (`failed`), else a refresh. Concurrent
   * requests of this call share one refresh, so a rotating provider never sees a refresh token that a sibling request
   * has just superseded.
   */
  async function accessToken(failed: string | null): Promise<string> {
    const cached = accessCache.get(p);
    if (cached !== undefined && cached.linkId === link.linkId && cached.token !== failed && cached.expiresAt - EXPIRY_MARGIN_MS > Date.now()) {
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
    if (res.status === 401) accessCache.delete(p);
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

  return { provider: p, address: link.address, get, getJson };
}
