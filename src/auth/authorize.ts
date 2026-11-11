// /authorize and /authorize/decision (DESIGN §2.1 steps 5–6; SEC-2, SEC-4, SEC-5, SEC-6, SEC-45, SEC-50, SEC-53, SEC-57).
// Every refusal on the consent page is a local error page: nothing is redirected to the client before the owner
// has approved or denied. Consent is never remembered.
//
// Arming (review R-5): GET /authorize never looks at the connect arming, so no unauthenticated answer depends on it
// (a stranger cannot poll for the moment a consent-phishing link would work). A valid request always gets the
// consent page; only an approval needs the arming, and "not armed" is revealed only after a fresh, successful
// passkey assertion. Deny never touches the arming (it needs no passkey, so it must not be able to disarm).
import { AuthorizationError, CimdFetchError, type AuthRequest, type OAuthHelpers } from '@cloudflare/workers-oauth-provider';
import type { AppDeps, RequestScope } from '../core/context';
import { sha256Hex, timingSafeEqualStr } from '../core/crypto';
import type { Env } from '../core/env';
import { htmlResponse, jsonResponse, newNonce } from '../core/http';
import type { ControlState } from '../core/state';
import { errName, jsonPostGate, methodNotAllowed, notFound, readJsonObject } from './edge';
import { ipKey } from './ip';
import { consentPage, errorPage } from './pages';
import { authenticationOptions, checkAuthentication } from './passkey';
import { OWNER_USER_ID, SCOPE_MCP, oauthHelpers } from './provider';

/**
 * Sent with `{"error":"not_armed"}` (and shown by the page script) only after a successful passkey assertion; it is
 * on no page anyone can fetch. It sends the owner back to their OWN Claude instead of coaching them to arm and retry
 * whatever link they were sent.
 */
export const NOT_ARMED_MESSAGE = 'Not approved: this bridge was not armed for a new connection. If you are connecting your own Claude, click Connect Claude now on your owner page, then start again from Claude itself; do not reuse this page or any link someone sent you. If you did not start this from your own Claude, close this page.';
const UNKNOWN_CLIENT_MESSAGE = 'This connection request does not come from the configured Claude client.';
const INVALID_REQUEST_MESSAGE = 'This authorization request is invalid.';
const PKCE_MESSAGE = 'This authorization request must use PKCE with the S256 method.';
export const DECISION_BODY_MAX = 16 * 1024;
const PKCE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;   // BASE64URL(SHA-256(verifier))
const HANDLE_RE = /^[A-Za-z0-9_-]{16,128}$/;
/**
 * The browser-binding cookie of a consent transaction, as workers-oauth-provider 1.2.4 sets it in beginConsent():
 * `__Host-oauth-consent-<first 16 hex of sha256(handle)>=<sha256(handle)>` (default cookie prefix; the cookie
 * format is asserted in authorize.test.ts).
 */
const CONSENT_COOKIE_BASE = '__Host-oauth-consent';

export async function handleAuthorize(req: Request, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const path = new URL(req.url).pathname;
  if (path === '/authorize') return req.method === 'GET' ? showConsent(req, env, deps, scope) : methodNotAllowed('GET');
  if (path === '/authorize/decision') return req.method === 'POST' ? decide(req, env, deps, scope) : methodNotAllowed('POST');
  return notFound();
}

/** True iff `clientId` is the one client this deployment accepts (own: the DO's active id; cimd: the allowlist). */
export function isPinnedClient(clientId: string | null | undefined, control: ControlState, deps: AppDeps): boolean {
  if (typeof clientId !== 'string' || clientId.length === 0) return false;
  if (deps.cfg.oauth.mode === 'own') return control.oauthClientId !== null && clientId === control.oauthClientId;
  return deps.cfg.oauth.cimdClientIds.includes(clientId);
}

function only(url: URL, name: string): string | null {
  const all = url.searchParams.getAll(name);
  return all.length === 1 ? (all[0] ?? null) : null;
}

async function showConsent(req: Request, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { cfg, log } = deps;
  const cid = scope.correlationId;
  const nonce = newNonce();
  const refuse = (status: number, message: string, reason: string): Response => {
    log.warn('consent', { cid, decision: 'refused', reason });
    return htmlResponse(errorPage(message, nonce), nonce, { status });
  };
  const control = scope.control ?? (await deps.state.getControl());

  // Every check below depends only on the request and the configured client: never on the connect arming (R-5) or
  // on whether a passkey is enrolled (R-7). A valid request gets the consent page in every state.
  // 1. Raw parameters before parseAuthRequest(), which looks the client up (a fetch for CIMD URLs).
  const url = new URL(req.url);
  if (!isPinnedClient(only(url, 'client_id'), control, deps)) return refuse(400, UNKNOWN_CLIENT_MESSAGE, 'client_pin');
  const redirectUri = only(url, 'redirect_uri');
  if (redirectUri === null || !cfg.oauth.redirectUris.includes(redirectUri)) return refuse(400, INVALID_REQUEST_MESSAGE, 'redirect_uri');
  const resources = url.searchParams.getAll('resource');
  if (resources.length > 1 || (resources.length === 1 && resources[0] !== cfg.resource)) return refuse(400, INVALID_REQUEST_MESSAGE, 'resource');

  // 2. The library's validation (client, exact redirect URI, response type, resource, PKCE method).
  const api = oauthHelpers(deps, env);
  let ar: AuthRequest;
  try {
    ar = await api.parseAuthRequest(req);
  } catch (e) {
    if (e instanceof AuthorizationError || e instanceof CimdFetchError) return refuse(400, INVALID_REQUEST_MESSAGE, 'parse');
    throw e;
  }
  // 3. S256 PKCE for every client, confidential ones included.
  if (ar.codeChallengeMethod !== 'S256' || typeof ar.codeChallenge !== 'string' || !PKCE_CHALLENGE_RE.test(ar.codeChallenge)) {
    return refuse(400, PKCE_MESSAGE, 'pkce');
  }
  // 4. The canonical resource only (the library would also map query variants onto it); the parsed request must
  //    still name the pinned client and a registered callback.
  if (ar.resource !== cfg.resource) return refuse(400, INVALID_REQUEST_MESSAGE, 'resource');
  if (!isPinnedClient(ar.clientId, control, deps) || !cfg.oauth.redirectUris.includes(ar.redirectUri)) {
    return refuse(400, INVALID_REQUEST_MESSAGE, 'request_mismatch');
  }

  // 5. Consent transaction (browser-bound handle cookie, 10 min, single use).
  let description;
  try {
    description = await api.describeConsent(ar);
  } catch (e) {
    if (e instanceof AuthorizationError || e instanceof CimdFetchError) return refuse(400, INVALID_REQUEST_MESSAGE, 'describe');
    throw e;
  }
  const consent = await api.beginConsent(ar);

  // 6. A stateless passkey challenge bound to this consent (purpose consent, bind sha256(handle)); nothing stored.
  const options = await authenticationOptions(deps, 'consent', await sha256Hex(consent.handle), await ipKey(scope.clientIp));

  // 7. The page. htmlResponse replaces the helper's CSP with ours and keeps its Set-Cookie.
  log.info('consent', { cid, decision: 'shown' });
  const html = consentPage({
    clientName: description.clientName,
    clientId: description.clientId,
    ...(description.clientDomain !== undefined ? { clientDomain: description.clientDomain } : {}),
    redirectHost: description.redirectHost,
    redirectIsLoopback: description.redirectIsLoopback,
    requestedScope: description.scope,
    resource: cfg.resource,
    handle: consent.handle,
    options,
  }, nonce);
  return htmlResponse(html, nonce, { headers: consent.headers });
}

/** Only the Set-Cookie headers of a consent helper's answer (drops its Location, CSP, …). */
function cookiesOf(h: Headers): Headers {
  const out = new Headers();
  for (const c of h.getSetCookie()) out.append('Set-Cookie', c);
  return out;
}

/** The first value of cookie `name`, parsed the way the provider parses it. */
function readCookie(req: Request, name: string): string | null {
  const header = req.headers.get('Cookie');
  if (header === null) return null;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return null;
}

/**
 * Whether this browser holds the binding cookie of the consent transaction `handle` (the same check the provider's
 * approveConsent/denyConsent make first). Checked before anything is consumed, so a request from another browser
 * can burn neither the passkey challenge nor the handle nor the arming (review R-5).
 */
async function hasConsentBinding(req: Request, handle: string): Promise<boolean> {
  const hash = await sha256Hex(handle);
  const bound = readCookie(req, `${CONSENT_COOKIE_BASE}-${hash.slice(0, 16)}`);
  return bound !== null && (await timingSafeEqualStr(bound, hash));
}

async function decide(req: Request, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { log, state } = deps;
  const cid = scope.correlationId;
  const fail = (status: number, error: string, reason: string, extra?: Record<string, string>): Response => {
    log.warn('consent', { cid, decision: 'rejected', reason, status });
    return jsonResponse(status, { error }, extra);
  };

  // SEC-50: same Origin and application/json before anything is read or changed (blocks text/plain form CSRF).
  const gate = jsonPostGate(req, deps.cfg);
  if (gate !== null) {
    log.warn('consent', { cid, decision: 'rejected', reason: 'gate', status: gate.status });
    return gate;
  }
  const body = await readJsonObject(req, DECISION_BODY_MAX);
  if (!body.ok) return fail(400, body.reason === 'too_large' ? 'too_large' : 'invalid_request', `body_${body.reason}`);
  const { handle, decision, assertion } = body.value;
  if (typeof handle !== 'string' || !HANDLE_RE.test(handle) || (decision !== 'approve' && decision !== 'deny')) {
    return fail(400, 'invalid_request', 'shape');
  }
  // The browser that opened the consent page, before anything is consumed.
  if (!(await hasConsentBinding(req, handle))) return fail(400, 'invalid_handle', 'binding');
  const api: OAuthHelpers = oauthHelpers(deps, env);

  if (decision === 'deny') {
    // Deny needs only the browser-bound handle and never touches the arming.
    let denied;
    try {
      denied = await api.denyConsent(req, handle);
    } catch (e) {
      if (e instanceof AuthorizationError) return fail(400, 'invalid_handle', 'handle');
      throw e;
    }
    log.info('consent', { cid, decision: 'deny' });
    return jsonResponse(200, { redirectTo: denied.redirectTo }, cookiesOf(denied.headers));
  }

  // Approve. 1. Lockout, stateless challenge bound to sha256(handle), UV assertion; the challenge is claimed (single
  //    use) only once the assertion verified.
  const outcome = await checkAuthentication(deps, assertion, 'consent', await sha256Hex(handle), await ipKey(scope.clientIp));
  if (!outcome.ok) {
    if (outcome.reason === 'locked') {
      return fail(429, 'locked', 'locked', { 'Retry-After': String(Math.max(1, outcome.retryAfterSec)) });
    }
    log.warn('passkey', { cid, decision: 'consent', reason: outcome.reason });
    return fail(403, 'invalid_assertion', `assertion_${outcome.reason}`);
  }
  // 2. The consent transaction: the stored request (never the posted one); the scope is exactly ['mcp']. This
  //    consumes the handle, so an expired or used handle never costs the arming.
  let approved;
  try {
    approved = await api.approveConsent(req, handle, { scope: [SCOPE_MCP] });
  } catch (e) {
    if (e instanceof AuthorizationError) return fail(400, 'invalid_handle', 'handle');
    throw e;
  }
  const control = scope.control ?? (await state.getControl());
  if (!isPinnedClient(approved.request.clientId, control, deps) || approved.request.resource !== deps.cfg.resource) {
    return fail(403, 'invalid_request', 'client_changed');
  }
  // 3. The arming, consumed atomically and only now, after a fresh passkey assertion. It also yields the grant stamp
  //    (DO clock): the grant is valid only while the stamp is not older than the DO's grantsNotBefore (P-2).
  const arm = await state.takeConnectArmForGrant();
  if (!arm.armed) {
    log.warn('consent', { cid, decision: 'rejected', reason: 'not_armed', status: 403 });
    return jsonResponse(403, { error: 'not_armed', message: NOT_ARMED_MESSAGE });
  }
  // 4. Grant + code. The stamp goes into the encrypted props (checked on /mcp) and the plaintext metadata (checked
  //    by the token guard on code exchange and refresh).
  let redirectTo: string;
  try {
    ({ redirectTo } = await api.completeAuthorization({
      request: approved.request,
      userId: OWNER_USER_ID,
      metadata: { grantedAt: arm.grantedAt },
      scope: [SCOPE_MCP],
      props: { v: 1, grantedAt: arm.grantedAt },
    }));
  } catch (e) {
    if (e instanceof AuthorizationError) return fail(400, 'invalid_request', 'complete');
    log.error('internal_error', { cid, route: '/authorize/decision', errName: errName(e) });
    throw e;
  }
  log.info('consent', { cid, decision: 'approve' });
  // 5. The redirect for the page script, with the helper's cookie updates.
  return jsonResponse(200, { redirectTo }, cookiesOf(approved.headers));
}
