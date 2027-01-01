// /token pre-handler (DESIGN §9.10, SEC-11, SEC-12, SEC-56, SEC-57). Runs after the edge guard and before the provider:
//  1. form content type and a body ≤ 8 KiB, else 400 invalid_request;
//  2. client-id pin (form, Basic, or an assertion's iss): own mode → the DO's active client id; cimd mode → one of
//     cfg.oauth.cimdClientIds; else 401 invalid_client;
//  3. authorization_code (review R-2): the code must have the issued shape AND be the genuine code of its grant,
//     established from the provider's own grant record in OAUTH_KV: the record exists, its authCodeId equals
//     sha256(code), its clientId is the (pinned) client the request names, and its stamp is not older than the DO's
//     grantsNotBefore (P-2). Anything else, including a record that cannot be read or parsed, is 400 invalid_grant
//     with nothing claimed and nothing revoked: knowing a grant id is not enough to touch the grant. Only then the
//     atomic single-use claim of sha256(code) in the DO; the loser of a race (or any replay inside the claim TTL)
//     gets 400 invalid_grant and the grant named in the code ends up revoked;
//     refresh_token (P-2): a refresh token whose grant record shows a stamp older than grantsNotBefore → 400
//     invalid_grant (an unreadable record is left to the provider; /mcp checks the stamp again);
//  4. the request is forwarded re-created with the same bytes;
//  5. after(res): the claim is released when the provider's answer is neither 200 nor invalid_grant.
// Who revokes on a replay: KV has no transactions, so a replay that revoked at once could delete the grant while
// the first use is still exchanging it (both would then fail, or the first use would write the grant back after
// the revocation). A per-code marker, claimed atomically in the DO by the first use when it completes and by
// every replay, decides: a replay that finds the first use completed revokes immediately; one that arrives while
// the first use is in flight leaves the revocation to it, and the first use revokes as soon as it completes. So
// of two concurrent exchanges exactly one answers 200 and the grant is revoked either way.
import type { AppDeps } from '../core/context';
import { b64urlDecode, sha256Hex, timingSafeEqualStr } from '../core/crypto';
import { jsonResponse } from '../core/http';
import type { ControlState } from '../core/state';
import { ISSUED_TOKEN_RE, chargeRateLimit, decodeUtf8, errName, hasMediaType, readBodyLimited } from './edge';
import { OWNER_USER_ID, oauthHelpers } from './provider';

export const TOKEN_BODY_MAX = 8192;
export const CODE_CLAIM_TTL_SEC = 600;
/** Key prefix of the per-code "first use completed / replay seen" marker (same 'authcode' namespace). */
const REPLAY_MARK = 'replay:';
/** The provider's grant ids: 16 chars of its base64url alphabet. Nothing else is ever revoked. */
const GRANT_ID_RE = /^[A-Za-z0-9_-]{16}$/;
/** Parameters the provider requires to be single-valued; checked here so we claim exactly what it will use. */
const SINGLE_VALUED = [
  'grant_type', 'code', 'code_verifier', 'redirect_uri', 'refresh_token', 'token', 'token_type_hint', 'scope',
  'client_secret', 'client_assertion', 'client_assertion_type',
] as const;

export type TokenGuardResult = { forward: Request; after(res: Response): Promise<void> } | { response: Response };

export interface TokenGuardOptions {
  /** The control state the edge guard already loaded (avoids a second DO call). */
  control?: ControlState;
  /** Correlation id for log lines. */
  cid?: string;
  /** Own mode: the address group's rate limit is spent, and this is its answer. Only a request that names the owner's client goes
   *  on, charged to that client's own budget. */
  limited?: Response;
}

type BasicCredentials = { kind: 'none' } | { kind: 'malformed' } | { kind: 'credentials'; clientId: string };

/** RFC 6749 §2.3.1 Basic credentials, decoded exactly as the provider decodes them. */
function parseBasic(header: string | null): BasicCredentials {
  if (header === null) return { kind: 'none' };
  const sp = header.search(/[ \t]/);
  if ((sp === -1 ? header : header.slice(0, sp)).toLowerCase() !== 'basic') return { kind: 'none' };
  if (sp === -1) return { kind: 'malformed' };
  const encoded = header.slice(sp).trim();
  if (encoded.length === 0 || /[ \t]/.test(encoded)) return { kind: 'malformed' };
  try {
    const creds = atob(encoded);
    const colon = creds.indexOf(':');
    if (colon < 0) return { kind: 'malformed' };
    return { kind: 'credentials', clientId: decodeURIComponent(creds.slice(0, colon).replace(/\+/g, ' ')) };
  } catch {
    return { kind: 'malformed' };
  }
}

/** The unverified `iss` of a client assertion (the provider uses it as the client id when client_id is absent). */
function assertionIssuer(assertion: string | null): string | null {
  if (assertion === null) return null;
  const parts = assertion.split('.');
  if (parts.length !== 3) return null;
  try {
    const text = decodeUtf8(b64urlDecode(parts[1] ?? ''));
    if (text === null) return null;
    const claims: unknown = JSON.parse(text);
    if (typeof claims !== 'object' || claims === null) return null;
    const iss = (claims as Record<string, unknown>).iss;
    return typeof iss === 'string' && iss.length > 0 && iss.length <= 2048 ? iss : null;
  } catch {
    return null;
  }
}

async function errorCodeOf(res: Response): Promise<string | null> {
  try {
    const body: unknown = await res.clone().json();
    if (typeof body === 'object' && body !== null && typeof (body as Record<string, unknown>).error === 'string') {
      return (body as Record<string, string>).error ?? null;
    }
  } catch {
    // not JSON
  }
  return null;
}

/** What the guard relies on in the provider's grant record (layout asserted against a real record in tests). */
export interface GrantFacts {
  clientId: string;
  /** sha256 hex of the grant's authorization code; kept by the provider after the code is used. */
  authCodeId: string | null;
  /** Our grant stamp from the record's plaintext metadata; 0 for grants issued before stamps existed. */
  grantedAt: number;
}

/**
 * The owner's grant record `grant:owner:<grantId>` as workers-oauth-provider 1.2.4 stores it in OAUTH_KV (JSON with
 * `id`, `userId`, `clientId`, `authCodeId` = sha256 hex of the code, our `metadata`). 'missing' when absent,
 * 'unreadable' when the read fails or the layout is not the expected one (a library upgrade): callers fail closed.
 */
export async function readGrantFacts(deps: AppDeps, grantId: string): Promise<GrantFacts | 'missing' | 'unreadable'> {
  if (!GRANT_ID_RE.test(grantId)) return 'missing';
  let text: string | null;
  try {
    text = await deps.env.OAUTH_KV.get(`grant:${OWNER_USER_ID}:${grantId}`, 'text');
  } catch {
    return 'unreadable';
  }
  if (text === null) return 'missing';
  let rec: unknown;
  try {
    rec = JSON.parse(text);
  } catch {
    return 'unreadable';
  }
  if (typeof rec !== 'object' || rec === null || Array.isArray(rec)) return 'unreadable';
  const r = rec as Record<string, unknown>;
  if (r.id !== grantId || r.userId !== OWNER_USER_ID || typeof r.clientId !== 'string') return 'unreadable';
  if (r.authCodeId !== undefined && r.authCodeId !== null && (typeof r.authCodeId !== 'string' || !/^[0-9a-f]{64}$/.test(r.authCodeId))) {
    return 'unreadable';
  }
  const meta = r.metadata;
  const stamp = typeof meta === 'object' && meta !== null ? (meta as Record<string, unknown>).grantedAt : undefined;
  return {
    clientId: r.clientId,
    authCodeId: typeof r.authCodeId === 'string' ? r.authCodeId : null,
    grantedAt: typeof stamp === 'number' && Number.isFinite(stamp) ? stamp : 0,
  };
}

export async function guardToken(req: Request, deps: AppDeps, opts: TokenGuardOptions = {}): Promise<TokenGuardResult> {
  const { cfg, log, state } = deps;
  const cid = opts.cid;
  /** True once the request named the owner's own client: until then a spent address budget answers everything. */
  let ours = opts.limited === undefined;
  const reject = (status: number, error: string, reason: string, headers?: HeadersInit): TokenGuardResult => {
    if (!ours && opts.limited !== undefined) return { response: opts.limited };
    log.warn('auth_reject', { cid, route: '/token', status, code: error, reason });
    return { response: jsonResponse(status, { error }, headers) };
  };

  // 1. Shape.
  if (!hasMediaType(req, 'application/x-www-form-urlencoded')) return reject(400, 'invalid_request', 'content_type');
  const body = await readBodyLimited(req, TOKEN_BODY_MAX);
  if (body === null) return reject(400, 'invalid_request', 'too_large');
  const text = decodeUtf8(body);
  if (text === null) return reject(400, 'invalid_request', 'encoding');
  const params = new URLSearchParams(text);
  for (const k of SINGLE_VALUED) if (params.getAll(k).length > 1) return reject(400, 'invalid_request', 'repeated_parameter');

  // 2. Client-id pin, before the provider looks anything up (in cimd mode a lookup is an outbound fetch).
  const basic = parseBasic(req.headers.get('Authorization'));
  const basicChallenge = basic.kind === 'none' ? undefined : { 'WWW-Authenticate': 'Basic realm="OAuth"' };
  if (basic.kind === 'malformed') return reject(401, 'invalid_client', 'basic_malformed', basicChallenge);
  const ids: string[] = [];
  if (basic.kind === 'credentials') ids.push(basic.clientId);
  const formIds = params.getAll('client_id').filter((v) => v !== '');
  if (formIds.length > 1) return reject(400, 'invalid_request', 'repeated_parameter');
  ids.push(...formIds);
  if (ids.length === 0) {
    const iss = assertionIssuer(params.get('client_assertion'));
    if (iss !== null) ids.push(iss);
  }
  if (ids.length === 0) return reject(401, 'invalid_client', 'client_id_missing', basicChallenge);
  let control: ControlState | undefined = opts.control;
  let allowed: (id: string) => boolean;
  if (cfg.oauth.mode === 'own') {
    control ??= await state.getControl();
    const active = control.oauthClientId;
    allowed = (id) => active !== null && id === active;
  } else {
    allowed = (id) => cfg.oauth.cimdClientIds.includes(id);
  }
  if (!ids.every(allowed)) return reject(401, 'invalid_client', 'client_pin', basicChallenge);
  const clientId = ids[0] ?? '';
  if (!ours) {
    const spent = await chargeRateLimit(deps.env.RL_AUTH, `client:${await sha256Hex(clientId)}`, deps, { cid: cid ?? '', route: '/token', method: req.method, reason: 'client' });
    if (spent !== null) return { response: spent };
    ours = true;
  }
  /** The DO's grant epoch (P-2), from the control state the edge guard loaded when there is one. */
  const notBefore = async (): Promise<number> => {
    control ??= await state.getControl();
    return control.grantsNotBefore ?? 0;
  };

  const revoke = async (grantId: string): Promise<void> => {
    if (!GRANT_ID_RE.test(grantId)) return;
    try {
      await oauthHelpers(deps).revokeGrant(grantId, OWNER_USER_ID);
    } catch (e) {
      log.error('internal_error', { cid, route: '/token', reason: 'replay_revoke_failed', errName: errName(e) });
    }
  };

  // 3. Authorization codes: genuine first (R-2), then single use.
  let claimed: { hash: string; grantId: string } | null = null;
  const grantType = params.get('grant_type');
  if (grantType === 'authorization_code') {
    const code = params.get('code') ?? '';
    if (!ISSUED_TOKEN_RE.test(code)) return reject(400, 'invalid_grant', 'code_format');
    const grantId = code.split(':')[1] ?? '';
    const hash = await sha256Hex(code);
    const grant = await readGrantFacts(deps, grantId);
    if (grant === 'unreadable') log.error('internal_error', { cid, route: '/token', reason: 'grant_unreadable' });
    if (grant === 'missing' || grant === 'unreadable') return reject(400, 'invalid_grant', 'code_unknown');
    if (grant.authCodeId === null || !(await timingSafeEqualStr(grant.authCodeId, hash))) return reject(400, 'invalid_grant', 'code_mismatch');
    if (grant.clientId !== clientId) return reject(400, 'invalid_grant', 'code_client');
    if (grant.grantedAt < (await notBefore())) return reject(400, 'invalid_grant', 'grant_stale');
    if (!(await state.claimOnce('authcode', hash, CODE_CLAIM_TTL_SEC))) {
      // A replay of the genuine code. Revoke now if the first use has completed; otherwise the first use revokes
      // when it completes.
      let firstUseCompleted = true;
      try {
        firstUseCompleted = !(await state.claimOnce('authcode', `${REPLAY_MARK}${hash}`, CODE_CLAIM_TTL_SEC));
      } catch (e) {
        log.error('internal_error', { cid, route: '/token', reason: 'replay_mark_failed', errName: errName(e) });
      }
      if (firstUseCompleted) await revoke(grantId);
      return reject(400, 'invalid_grant', 'code_replay');
    }
    claimed = { hash, grantId };
  } else if (grantType === 'refresh_token') {
    // Grants older than the epoch are refused (P-2). Other refresh tokens can never be valid; the provider says so.
    const refreshToken = params.get('refresh_token');
    if (refreshToken !== null && ISSUED_TOKEN_RE.test(refreshToken)) {
      const grant = await readGrantFacts(deps, refreshToken.split(':')[1] ?? '');
      if (typeof grant === 'object' && grant.grantedAt < (await notBefore())) return reject(400, 'invalid_grant', 'grant_stale');
    }
  }

  // 4. Forward the same bytes.
  const headers = new Headers(req.headers);
  headers.delete('Content-Length');
  const forward = new Request(req.url, { method: 'POST', headers, body });

  // 5. Release or confirm the claim once the provider has answered.
  const claim = claimed;
  return {
    forward,
    after: async (res: Response): Promise<void> => {
      if (claim === null) return;
      try {
        const kept = res.status === 200 || (await errorCodeOf(res)) === 'invalid_grant';
        if (!kept) {
          await state.releaseOnce('authcode', claim.hash);
          return;
        }
        // This first use is complete. A replay that arrived meanwhile left the revocation to us.
        if (!(await state.claimOnce('authcode', `${REPLAY_MARK}${claim.hash}`, CODE_CLAIM_TTL_SEC))) await revoke(claim.grantId);
      } catch (e) {
        // Failing to release keeps the code unusable until the claim expires (fail closed).
        log.error('internal_error', { cid, route: '/token', reason: 'code_claim_after', errName: errName(e) });
      }
    },
  };
}
