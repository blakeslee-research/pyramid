// Linking a work mail account (DESIGN §14.3): OAuth 2.0 authorization code with PKCE, driven from the owner page.
//
//   GET  /owner/link/start?provider=m365|gmail   owner session → 303 to the provider's sign-in, with a state bound to
//                                                 this session (HMAC) and a PKCE challenge derived from the state
//   GET  /owner/link/callback?code&state          the provider's redirect. The owner session cookie is SameSite=Strict, so
//                                                 it is NOT sent on this cross-site navigation: nothing is exchanged here.
//                                                 The page only shows a "Finish linking" form carrying code and state.
//   POST /owner/link/finish                       same-origin form: Origin, owner session, the state's MAC under THIS
//                                                 session, its expiry and single use are checked; then the code is
//                                                 exchanged, the granted scopes must be read-only, the account must be the
//                                                 configured address, and the refresh token is sealed and stored.
//
// The authorization code never reaches anything but the owner's browser and the provider's token endpoint; the
// refresh token never leaves the Worker (it is stored only sealed). Unlinking is an ordinary owner action (owner.ts).
import { isLinkable, LINKED_PROVIDERS, type LinkedProvider } from '../core/config';
import type { AppDeps, RequestScope } from '../core/context';
import { b64urlEncode, randomToken, sha256Hex, timingSafeEqualStr } from '../core/crypto';
import type { Env } from '../core/env';
import { BridgeError } from '../core/errors';
import { baseHeaders, htmlResponse, newNonce } from '../core/http';
import { LIMITS } from '../core/limits';
import { forgetLinkedAccessTokens } from '../linked/access';
import { authorizeUrl, checkScopes, exchangeCode, PROVIDER_NAMES, tokenIdentity } from '../linked/oauth';
import { linkMac, sealToken } from '../linked/seal';
import { errName, hasMediaType, isSameOrigin, readTextLimited } from './edge';
import { errorPage, linkFinishPage } from './pages';
import { readOwnerSession, type OwnerSession } from './session';

const STATE_RE = /^(m365|gmail)\.([A-Za-z0-9_-]{22})\.([1-9][0-9]{9})\.([A-Za-z0-9_-]{43})$/;
/** Authorization codes: Microsoft (long, with . - _) and Google (with /). */
const CODE_RE = /^[A-Za-z0-9._~\-/+=*!]{8,4096}$/;
const PROVIDER_ERROR_RE = /^[a-z_]{1,64}$/;
const FINISH_BODY_MAX = 16 * 1024;

function isProvider(v: unknown): v is LinkedProvider {
  return typeof v === 'string' && (LINKED_PROVIDERS as readonly string[]).includes(v);
}

function seeOther(deps: AppDeps, path: string): Response {
  const h = baseHeaders();
  h.set('Location', `${deps.cfg.origin}${path}`);
  return new Response(null, { status: 303, headers: h });
}

function errorHtml(status: number, message: string): Response {
  const nonce = newNonce();
  return htmlResponse(errorPage(message, nonce, { href: '/owner', text: 'Open the owner page' }), nonce, { status });
}

/** The PKCE verifier of a state: derived from its nonce, so nothing has to be stored between start and finish. */
async function verifierFor(env: Env, nonce: string): Promise<string | null> {
  return linkMac(env, `pkce.${nonce}`);
}

async function challengeFor(verifier: string): Promise<string> {
  return b64urlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
}

async function stateMac(env: Env, p: LinkedProvider, nonce: string, exp: string, session: Pick<OwnerSession, 'tokenHash'>): Promise<string | null> {
  return linkMac(env, `state.${p}.${nonce}.${exp}.${session.tokenHash}`);
}

export async function linkStart(req: Request, url: URL, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const session = await readOwnerSession(req, deps);
  if (session === null) return seeOther(deps, '/owner/login');
  const p = url.searchParams.get('provider');
  if (!isProvider(p)) return errorHtml(400, 'Unknown account type.');
  if (!isLinkable(deps.cfg, p)) {
    return errorHtml(409, `${PROVIDER_NAMES[p]} cannot be linked yet: its variables, its client secret or LINKED_TOKEN_KEY are missing or invalid (see Configuration problems on the owner page).`);
  }
  const nonce = randomToken(16);
  const exp = String(Math.floor(deps.now() / 1000) + LIMITS.linkStateTtlSec);
  const mac = await stateMac(env, p, nonce, exp, session);
  const verifier = await verifierFor(env, nonce);
  if (mac === null || verifier === null) return errorHtml(409, 'LINKED_TOKEN_KEY is missing or weak.');
  const target = authorizeUrl(deps.cfg, p, { state: `${p}.${nonce}.${exp}.${mac}`, codeChallenge: await challengeFor(verifier) });
  if (target === null) return errorHtml(409, 'This account type is not configured.');
  deps.log.info('owner_action', { cid: scope.correlationId, decision: `link-start-${p}` });
  const h = baseHeaders();
  h.set('Location', target);
  return new Response(null, { status: 303, headers: h });
}

/** The provider's redirect: no session is available here (SameSite=Strict); only show the Finish form. */
export async function linkCallback(url: URL, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const state = url.searchParams.get('state') ?? '';
  const m = STATE_RE.exec(state);
  if (m === null) return errorHtml(400, 'This sign-in response is not valid for this bridge. Start linking again from the owner page.');
  const p = m[1] as LinkedProvider;
  if (Number(m[3]) * 1000 < deps.now()) return errorHtml(400, 'This sign-in took too long. Start linking again from the owner page.');
  const providerError = url.searchParams.get('error');
  if (providerError !== null) {
    const code = PROVIDER_ERROR_RE.test(providerError) ? providerError : 'error';
    deps.log.warn('owner_action', { cid: scope.correlationId, decision: `link-callback-${p}`, reason: code });
    return errorHtml(400, `${PROVIDER_NAMES[p]} did not grant access (${code}). Nothing was linked. If your organization requires an administrator to approve the app, ask them to, then link again.`);
  }
  const code = url.searchParams.get('code') ?? '';
  if (!CODE_RE.test(code)) return errorHtml(400, 'This sign-in response has no valid authorization code. Start linking again from the owner page.');
  const nonce = newNonce();
  return htmlResponse(linkFinishPage({ providerName: PROVIDER_NAMES[p], address: deps.cfg.linked[p]?.address ?? '', code, state }, nonce), nonce);
}

export async function linkFinish(req: Request, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { cfg, log, state: store } = deps;
  const cid = scope.correlationId;
  if (!isSameOrigin(req, cfg)) {
    log.warn('owner_action', { cid, reason: 'origin' });
    return errorHtml(403, 'Cross-origin request refused.');
  }
  const session = await readOwnerSession(req, deps);
  if (session === null) {
    return errorHtml(401, 'Your owner session ended before linking finished, so nothing was linked. Sign in on the owner page and link again (the sign-in takes at most 10 minutes).');
  }
  if (!hasMediaType(req, 'application/x-www-form-urlencoded')) return errorHtml(400, 'Unsupported request.');
  const text = await readTextLimited(req, FINISH_BODY_MAX);
  if (text === null) return errorHtml(400, 'Unsupported request.');
  const params = new URLSearchParams(text);
  const state = params.get('state') ?? '';
  const code = params.get('code') ?? '';
  const m = STATE_RE.exec(state);
  if (m === null || !CODE_RE.test(code)) return errorHtml(400, 'This linking form is not valid. Start linking again from the owner page.');
  const [, provider, nonce, exp, mac] = m as unknown as [string, LinkedProvider, string, string, string];
  const expected = await stateMac(env, provider, nonce, exp, session);
  if (expected === null || !(await timingSafeEqualStr(expected, mac))) {
    log.warn('owner_action', { cid, decision: `link-finish-${provider}`, reason: 'state_mac' });
    return errorHtml(403, 'This linking form was not started from your current owner session. Start linking again from the owner page.');
  }
  if (Number(exp) * 1000 < deps.now()) return errorHtml(400, 'This sign-in took too long. Start linking again from the owner page.');
  if (!isLinkable(cfg, provider)) return errorHtml(409, `${PROVIDER_NAMES[provider]} cannot be linked: its configuration changed.`);
  // Single use: a reloaded or replayed form changes nothing (and the provider refuses a reused code anyway).
  if (!(await store.claimUse('owner-action', await sha256Hex(`link:${state}`), LIMITS.linkStateTtlSec + 60))) {
    return errorHtml(409, 'This linking form was already submitted. Open the owner page to see the result.');
  }
  const name = PROVIDER_NAMES[provider];
  const account = cfg.linked[provider]!;
  try {
    const verifier = await verifierFor(env, nonce);
    if (verifier === null) return errorHtml(409, 'LINKED_TOKEN_KEY is missing or weak.');
    const grant = await exchangeCode(deps, provider, code, verifier);
    const scopes = checkScopes(provider, grant.scope);
    if (scopes !== 'ok') {
      log.warn('owner_action', { cid, decision: `link-finish-${provider}`, reason: `scope_${scopes}` });
      return errorHtml(400, scopes === 'excess'
        ? `${name} granted more than read-only mail access, so the account was not linked: the bridge stores only tokens that cannot change or send mail. Remove every API permission except the read-only ones from the app registration (see docs/DEPLOY.md), then link again.`
        : `${name} did not grant read access to mail, so the account was not linked. Approve the requested access when signing in.`);
    }
    if (grant.refreshToken === null) {
      return errorHtml(400, `${name} returned no refresh token, so the bridge could not keep access. Link again and approve the consent screen.`);
    }
    const identities = await tokenIdentity(deps, provider, grant.accessToken);
    if (!identities.includes(account.address)) {
      log.warn('owner_action', { cid, decision: `link-finish-${provider}`, reason: 'identity_mismatch' });
      return errorHtml(400, `You signed in to ${name} with another account than ${account.address}, the address configured for this bridge. Nothing was linked. Link again and choose ${account.address}.`);
    }
    const sealed = await sealToken(env, provider, account.address, grant.refreshToken);
    await store.linkedPut(provider, account.address, sealed);
    forgetLinkedAccessTokens();
  } catch (e) {
    const code = e instanceof BridgeError ? e.code : 'internal';
    log.error('owner_action', { cid, decision: `link-finish-${provider}`, reason: code, errName: errName(e) });
    return errorHtml(502, `Linking ${name} failed (${code}). Nothing was linked. Start linking again from the owner page.`);
  }
  log.info('owner_action', { cid, decision: `linked-${provider}` });
  return seeOther(deps, `/owner?notice=linked-${provider}`);
}
