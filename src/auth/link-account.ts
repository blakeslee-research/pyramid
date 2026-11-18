// Signing in a Google or Microsoft mail account declared on the owner panel (S2; DESIGN §14.3, plan §3.4): OAuth 2.0
// authorization code with PKCE (S256), per panel account and its app.
//
//   GET  /owner/link/start?account=<id>&mode=full|readonly
//        owner session (else 303 to the login page). The account must be in the stored settings with an app whose
//        client secret is stored. Builds a nonce, the PKCE verifier linkMac('pkce:'+nonce) (never stored) and its S256
//        challenge, and the state `v2.<b64url payload>.<linkMac>` binding the account, the app and a hash of its client
//        id, this session, the nonce, the time, the mode and the requested scope level; 303 to the provider.
//   GET  /owner/link/callback?code&state | ?error&state
//        the provider's redirect. The session cookie is SameSite=Strict and is NOT sent on this cross-site navigation:
//        nothing is exchanged here. A well-formed, unexpired state with a valid MAC renders the Finish form (code and
//        state); a provider error renders its refusal page (a closed vocabulary, never the provider's text).
//   POST /owner/link/finish
//        checks, in order: Origin; session; the form (the CSRF token cannot be part of this form, since the callback
//        renders without a session: the state's session binding below plays that part, together with Origin and the
//        SameSite=Strict session); the state MAC and its session binding; age at most 15 minutes; single use
//        (claimUse 'owner-action', 'link:'+nonce); the account still names that app with that client id. Then: the
//        code exchange (the egress attaches the app's client credentials), the granted-scope check, the identity pin,
//        the pin against the existing link (if any), sealLink + linkPut, forgetAccessTokens + noteAuthFor, and a 303 to
//        the accounts page with a notice.
//
// Nothing here downgrades or deletes a link because a switch changed: switches act per call through the abilities pin.
// Refusal pages and log lines never contain a code, token, id_token, verifier, client secret or provider text.
import type { AppDeps, RequestScope } from '../core/context';
import { b64urlDecode, b64urlEncode, randomToken, sha256Hex, timingSafeEqualStr } from '../core/crypto';
import type { Env } from '../core/env';
import { BridgeError } from '../core/errors';
import { baseHeaders, htmlResponse, newNonce } from '../core/http';
import { LIMITS } from '../core/limits';
import { secretRefOf } from '../core/secrets';
import { stateCall } from '../core/state';
import { forgetAccessTokens, OAUTH_HEALTH_FINGERPRINT } from '../gateway/oauth/access';
import { identityOf } from '../gateway/oauth/identity';
import {
  adminConsentUrl, authorizeUrl, checkGranted, exchangeCode, grantExceeds, parseScopes, PROVIDER_LABELS, requestedScopes, type OAuthApp,
  type TokenGrant,
} from '../gateway/oauth/providers';
import { clientIdHash, linkBindingFor, linkMac, openLink, sealLink } from '../gateway/oauth/seal';
import type { PanelAccount, PanelApp } from '../settings/doc';
import { loadSettings } from '../settings/store';
import { errName, hasMediaType, isSameOrigin, readTextLimited } from './edge';
import { errorPage, linkFinishPage } from './pages';
import { TOKEN_KEY_MISSING_TEXT } from './pages/layout';
import { readOwnerSession, type OwnerSession } from './session';

/** The three routes of the flow (owner.ts routes them; the panel links to the start route). */
export const LINK_PATHS = Object.freeze({ start: '/owner/link/start', callback: '/owner/link/callback', finish: '/owner/link/finish' } as const);
/** `full`: the account's switches (after read-only) decide the scopes; `readonly`: read scopes only. */
export type LinkMode = 'full' | 'readonly';

/** The start URL (path and query) for `account` in `mode`. */
export function linkStartPath(account: string, mode: LinkMode = 'full'): string {
  return `${LINK_PATHS.start}?${new URLSearchParams({ account, mode }).toString()}`;
}

/**
 * Where a successful sign-in lands: the accounts page with `notice=signed-in`, `account=<id>`, `kind=personal|organisation`
 * and `grant=exact|extra` (extra: the sign-in allows more than the switches asked for; Pyramid blocks it). No address,
 * no scope string, nothing secret in the URL: the page reads the address from linkList.
 */
export const SIGNED_IN_NOTICE = 'signed-in';

/** Every refusal of the flow (the reason in the owner_action line and the code word on its page). */
export type LinkRefusal = 'access_denied' | 'admin_policy_enforced' | 'consent_required' | 'interaction_required' | 'no_refresh_token'
  | 'scope_missing' | 'scope_unknown' | 'identity_mismatch' | 'identity_unreadable' | 'tenant_mismatch' | 'link_unopenable'
  | 'link_other_provider' | 'app_credentials_rejected';

/** The clean-up steps after which a panel account can be signed in afresh (link_unopenable, link_other_provider). */
const START_AFRESH = 'To sign in afresh: open the account on the Accounts page and choose “Remove this account”, run the clean-up it then offers (“Delete the stored sign-in and data”), add the account again and sign in.';

const ACCOUNT_RE = /^[a-z][a-z0-9-]{1,30}$/;
const APP_RE = /^[a-z][a-z0-9-]{1,30}$/;
const NONCE_RE = /^[A-Za-z0-9_-]{22}$/;
const STATE_RE = /^v2\.([A-Za-z0-9_-]{40,1000})\.([A-Za-z0-9_-]{43})$/;
/** Authorization codes: Microsoft (long, with . - _) and Google (with /). */
const CODE_RE = /^[A-Za-z0-9._~\-/+=*!]{8,4096}$/;
const PROVIDER_ERROR_RE = /^[a-z_]{1,64}$/;
const FINISH_BODY_MAX = 16 * 1024;
/** Clock skew tolerated on the state's issue time (seconds). */
const SKEW_SEC = 60;

/** The decoded state payload. `l`: the requested scope level (r = read, w = write, ws = write and send). */
interface StatePayload { a: string; p: string; r: 'google' | 'microsoft'; c: string; s: string; n: string; t: number; m: LinkMode; l: 'r' | 'w' | 'ws' }

function seeOther(deps: AppDeps, path: string): Response {
  const h = baseHeaders();
  h.set('Location', `${deps.cfg.origin}${path}`);
  return new Response(null, { status: 303, headers: h });
}

function errorHtml(status: number, message: string): Response {
  const nonce = newNonce();
  return htmlResponse(errorPage(message, nonce, { href: '/owner/accounts', text: 'Open the accounts page' }), nonce, { status });
}

/** The session part of the state: the first 16 hex of sha256(session token hash). */
async function sessionBinding(session: Pick<OwnerSession, 'tokenHash'>): Promise<string> {
  return (await sha256Hex(session.tokenHash)).slice(0, 16);
}

/** The PKCE verifier of a nonce: derived, so nothing has to be stored between start and finish (43 characters). */
async function verifierFor(env: Env, nonce: string): Promise<string | null> {
  return linkMac(env, `pkce:${nonce}`);
}

async function challengeFor(verifier: string): Promise<string> {
  return b64urlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
}

function levelOf(ops: { read: boolean; write: boolean; send: boolean }, draftOnly: boolean, provider: 'google' | 'microsoft'): 'r' | 'w' | 'ws' {
  if (!ops.write && !ops.send) return 'r';
  // Microsoft: send with draft-only on at sign-in leaves Mail.Send out (structural draft-only).
  return ops.send && (provider === 'google' || !draftOnly) ? 'ws' : 'w';
}

function scopesOfLevel(provider: 'google' | 'microsoft', l: 'r' | 'w' | 'ws'): string[] {
  return requestedScopes(provider, { read: true, write: l !== 'r', send: l === 'ws' }, false);
}

/** The ops a sign-in asks for: the account's switches after read-only, or read only. */
function opsOf(acct: PanelAccount, mode: LinkMode): { read: boolean; write: boolean; send: boolean } {
  if (mode === 'readonly' || acct.readOnly) return { read: true, write: false, send: false };
  return { read: true, write: acct.ops.write, send: acct.ops.send };
}

function oauthApp(id: string, app: Readonly<PanelApp>): OAuthApp {
  return { id, provider: app.provider, clientId: app.clientId, authority: app.authority };
}

interface FoundAccount { acct: Readonly<PanelAccount>; app: OAuthApp; secretRef: string }

/** The account and its app from the stored settings (validated view), or null. Throws when the settings cannot be read. */
async function panelAccount(deps: AppDeps, cid: string, account: string): Promise<FoundAccount | null> {
  const snap = await loadSettings(deps, cid);
  if (snap.source === 'unavailable') throw new BridgeError('internal', { reason: 'settings_unavailable' });
  if (snap.source !== 'store') return null;
  const acct = snap.view.accounts?.find((a) => a.id === account);
  if (acct === undefined) return null;
  const app = snap.view.apps?.[acct.app];
  if (app === undefined || !APP_RE.test(acct.app)) return null;
  return { acct, app: oauthApp(acct.app, app), secretRef: app.secretRef };
}

async function stateMac(env: Env, payloadB64: string): Promise<string | null> {
  return linkMac(env, `v2.${payloadB64}`);
}

/** The payload of a well-formed state whose MAC verifies (no session check here), or null. */
async function openState(env: Env, state: string): Promise<StatePayload | null> {
  const m = STATE_RE.exec(state);
  if (m === null) return null;
  const expected = await stateMac(env, m[1]!);
  if (expected === null || !(await timingSafeEqualStr(expected, m[2]!))) return null;
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(b64urlDecode(m[1]!)));
  } catch {
    return null;
  }
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const keys = Object.keys(o).sort().join(',');
  if (keys !== 'a,c,l,m,n,p,r,s,t') return null;
  if (typeof o.a !== 'string' || !ACCOUNT_RE.test(o.a) || typeof o.p !== 'string' || !APP_RE.test(o.p)
    || (o.r !== 'google' && o.r !== 'microsoft') || typeof o.c !== 'string' || !/^[0-9a-f]{12}$/.test(o.c)
    || typeof o.s !== 'string' || !/^[0-9a-f]{16}$/.test(o.s) || typeof o.n !== 'string' || !NONCE_RE.test(o.n)
    || typeof o.t !== 'number' || !Number.isSafeInteger(o.t) || (o.m !== 'full' && o.m !== 'readonly')
    || (o.l !== 'r' && o.l !== 'w' && o.l !== 'ws')) {
    return null;
  }
  return o as unknown as StatePayload;
}

function tooOld(deps: AppDeps, t: number): boolean {
  const now = Math.floor(deps.now() / 1000);
  return t > now + SKEW_SEC || now - t > LIMITS.linkStateTtlSec;
}

/** The page of a refusal: what happened and what to do, never provider text. */
function refusalPage(code: LinkRefusal, provider: 'google' | 'microsoft', app: OAuthApp | null): Response {
  const name = PROVIDER_LABELS[provider];
  const tail = ' Nothing was signed in.';
  const text: Record<LinkRefusal, string> = {
    access_denied: `The sign-in was declined at ${name}.${tail}`,
    admin_policy_enforced: `${name} blocked this app for the account: the organisation's administrator must allow it (Google Workspace: Admin console, Security, Access and data control, API controls, Manage App Access, Configure new app, search the client ID, Trusted; it may take up to 24 hours).${tail}`,
    consent_required: `The organisation requires an administrator to approve this app.${provider === 'microsoft' && app !== null ? ` Ask the administrator to open ${adminConsentUrl(app)} (with their own tenant in place of "organizations" if needed) and approve, then sign in again.` : ' Ask the administrator to approve it, then sign in again.'}${tail}`,
    interaction_required: `${name} needs more from you or your administrator before this app may sign in.${provider === 'microsoft' && app !== null ? ` If an administrator must approve the app, give them ${adminConsentUrl(app)}.` : ''}${tail}`,
    no_refresh_token: `${name} returned no lasting sign-in (no refresh token), so Pyramid could not keep access. Sign in again and approve the consent screen.${tail}`,
    scope_missing: `${name} did not grant every permission the account's switches need (a permission was unticked or refused). Sign in again and allow all requested permissions, or sign in read-only.${tail}`,
    scope_unknown: `${name} granted a permission Pyramid does not use and will not store (for example full mailbox deletion or file access). Remove the extra API permissions from the app registration, then sign in again.${tail}`,
    identity_mismatch: `This sign-in is for a different ${name} account than the one this panel account was signed in with before. Choose the same account. If you meant to use another account, open this account on the Accounts page, choose “Remove this account”, run the clean-up it then offers (“Delete the stored sign-in and data”) and add the account again.${tail}`,
    identity_unreadable: `Pyramid could not confirm which ${name} account signed in.${tail}`,
    tenant_mismatch: `The ${name} account is not of the kind or organisation this app allows (its authority setting).${tail}`,
    link_unopenable: `The stored sign-in of this panel account can no longer be opened (the deployment secret LINKED_TOKEN_KEY or the app's client ID changed), so this sign-in cannot be checked against it. ${START_AFRESH}${tail}`,
    link_other_provider: `This panel account still has a stored sign-in from ${PROVIDER_LABELS[provider === 'google' ? 'microsoft' : 'google']} (from before its app changed), so a ${name} sign-in cannot replace it. ${START_AFRESH}${tail}`,
    app_credentials_rejected: `${name} refused this app's client id or secret. Check the app on the Provider apps page: the secret may have expired, or the wrong value was pasted.${tail}`,
  };
  return errorHtml(400, `${text[code]} (${code})`);
}

function providerRefusal(err: string): LinkRefusal | null {
  if (err === 'access_denied' || err === 'admin_policy_enforced' || err === 'consent_required' || err === 'interaction_required') return err;
  return null;
}

export async function linkStart(req: Request, url: URL, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const cid = scope.correlationId;
  const session = await readOwnerSession(req, deps);
  if (session === null) return seeOther(deps, '/owner/login');
  const account = url.searchParams.get('account') ?? '';
  const modeRaw = url.searchParams.get('mode') ?? 'full';
  if (!ACCOUNT_RE.test(account) || account === 'icloud' || (modeRaw !== 'full' && modeRaw !== 'readonly')) return errorHtml(400, 'Unknown account.');
  const mode: LinkMode = modeRaw;
  let found: FoundAccount | null = null;
  let stored = new Set<string>();
  try {
    found = await panelAccount(deps, cid, account);
    stored = found === null ? new Set<string>() : new Set<string>((await stateCall(deps.state, 'secretList')).map((s) => s.name));
  } catch (e) {
    deps.log.error('owner_action', { cid, decision: 'link-start', reason: 'settings_unavailable', errName: errName(e) });
    return errorHtml(503, 'The panel settings cannot be read right now. Try again in a moment.');
  }
  if (found === null) return errorHtml(404, 'This account is not on the panel (or its app is missing). Add it on the accounts page first.');
  const { acct, app, secretRef } = found;
  if (secretRef !== (await secretRefOf(app)) || !stored.has(secretRef)) {
    return errorHtml(409, `The ${PROVIDER_LABELS[app.provider]} app of this account has no stored client secret. Open the app on the Provider apps page and enter its client secret under “Change this app” first.`);
  }
  const nonce = randomToken(16);
  const verifier = await verifierFor(env, nonce);
  if (verifier === null) return errorHtml(409, TOKEN_KEY_MISSING_TEXT);
  const l = levelOf(opsOf(acct, mode), acct.draftOnly, app.provider);
  const payload: StatePayload = {
    a: account, p: app.id, r: app.provider, c: await clientIdHash(app.clientId), s: await sessionBinding(session), n: nonce,
    t: Math.floor(deps.now() / 1000), m: mode, l,
  };
  const b64 = b64urlEncode(JSON.stringify(payload));
  const mac = await stateMac(env, b64);
  if (mac === null) return errorHtml(409, TOKEN_KEY_MISSING_TEXT);
  const location = authorizeUrl(deps.cfg.origin, app, {
    state: `v2.${b64}.${mac}`, codeChallenge: await challengeFor(verifier), scopes: scopesOfLevel(app.provider, l),
    ...(acct.loginHint !== undefined ? { loginHint: acct.loginHint } : {}),
  });
  deps.log.info('owner_action', { cid, decision: 'link-start', reason: mode });
  const h = baseHeaders();
  h.set('Location', location);
  return new Response(null, { status: 303, headers: h });
}

/** The provider's redirect: no session is available here (SameSite=Strict); only the Finish form or a refusal page. */
export async function linkCallback(url: URL, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const cid = scope.correlationId;
  const payload = await openState(deps.env, url.searchParams.get('state') ?? '');
  if (payload === null) return errorHtml(400, 'This sign-in response is not valid for this gateway. Start signing in again from the accounts page.');
  if (tooOld(deps, payload.t)) return errorHtml(400, 'This sign-in took too long. Start signing in again from the accounts page.');
  const providerError = url.searchParams.get('error');
  if (providerError !== null) {
    const word = PROVIDER_ERROR_RE.test(providerError) ? providerError : 'error';
    deps.log.warn('owner_action', { cid, decision: 'link-callback', reason: word });
    const refusal = providerRefusal(word);
    if (refusal === null) return errorHtml(400, `${PROVIDER_LABELS[payload.r]} did not grant access. Nothing was signed in. Start signing in again from the accounts page.`);
    let app: OAuthApp | null = null;
    if (refusal === 'consent_required' || refusal === 'interaction_required') {
      try {
        app = (await panelAccount(deps, cid, payload.a))?.app ?? null;
      } catch {
        app = null;
      }
    }
    return refusalPage(refusal, payload.r, app);
  }
  const code = url.searchParams.get('code') ?? '';
  if (!CODE_RE.test(code)) return errorHtml(400, 'This sign-in response has no valid authorization code. Start signing in again from the accounts page.');
  const nonce = newNonce();
  return htmlResponse(linkFinishPage({ providerName: PROVIDER_LABELS[payload.r], address: payload.a, code, state: url.searchParams.get('state') ?? '' }, nonce), nonce);
}

export async function linkFinish(req: Request, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { cfg, log, state: store } = deps;
  const cid = scope.correlationId;
  const refuse = (code: LinkRefusal, provider: 'google' | 'microsoft', app: OAuthApp | null): Response => {
    log.warn('owner_action', { cid, decision: 'link-finish', reason: code });
    return refusalPage(code, provider, app);
  };
  // 1. Origin.
  if (!isSameOrigin(req, cfg)) {
    log.warn('owner_action', { cid, reason: 'origin' });
    return errorHtml(403, 'Cross-origin request refused.');
  }
  // 2. Session.
  const session = await readOwnerSession(req, deps);
  if (session === null) {
    return errorHtml(401, 'Your owner session ended before signing in finished, so nothing was signed in. Sign in on the owner page and start again (the sign-in takes at most 15 minutes).');
  }
  // 3. The form (see the header: the session-bound state stands in for the CSRF token this form cannot carry).
  if (!hasMediaType(req, 'application/x-www-form-urlencoded')) return errorHtml(400, 'Unsupported request.');
  const text = await readTextLimited(req, FINISH_BODY_MAX);
  if (text === null) return errorHtml(400, 'Unsupported request.');
  const params = new URLSearchParams(text);
  const stateText = params.get('state') ?? '';
  const code = params.get('code') ?? '';
  if (!CODE_RE.test(code)) return errorHtml(400, 'This sign-in form is not valid. Start signing in again from the accounts page.');
  // 4. The state MAC and the session binding.
  const payload = await openState(env, stateText);
  if (payload === null || !(await timingSafeEqualStr(payload.s, await sessionBinding(session)))) {
    log.warn('owner_action', { cid, decision: 'link-finish', reason: 'state_mac' });
    return errorHtml(403, 'This sign-in form was not started from your current owner session. Start signing in again from the accounts page.');
  }
  // 5. Age.
  if (tooOld(deps, payload.t)) return errorHtml(400, 'This sign-in took too long. Start signing in again from the accounts page.');
  // 6. Single use: a reloaded or replayed form changes nothing (and the provider refuses a reused code anyway).
  if (!(await store.claimUse('owner-action', `link:${payload.n}`, LIMITS.linkStateTtlSec))) {
    return errorHtml(409, 'This sign-in form was already submitted. Open the accounts page to see the result.');
  }
  // 7. The account still names that app, with that client id.
  let found: FoundAccount | null = null;
  try {
    found = await panelAccount(deps, cid, payload.a);
  } catch (e) {
    log.error('owner_action', { cid, decision: 'link-finish', reason: 'settings_unavailable', errName: errName(e) });
    return errorHtml(503, 'The panel settings cannot be read right now, so nothing was signed in. Start again in a moment.');
  }
  if (found === null || found.app.id !== payload.p || found.app.provider !== payload.r || (await clientIdHash(found.app.clientId)) !== payload.c) {
    log.warn('owner_action', { cid, decision: 'link-finish', reason: 'account_changed' });
    return errorHtml(409, 'This account or its app changed on the panel while you were signing in. Nothing was signed in. Start again from the accounts page.');
  }
  const { app } = found;
  const provider = app.provider;
  const name = PROVIDER_LABELS[provider];
  const requested = scopesOfLevel(provider, payload.l);
  let notice: string;
  try {
    const verifier = await verifierFor(env, payload.n);
    if (verifier === null) return errorHtml(409, TOKEN_KEY_MISSING_TEXT);
    let grant: TokenGrant;
    try {
      grant = await exchangeCode(deps, app, code, verifier, requested);
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'upstream_auth_failed' && e.detail.reason === 'consent_required') return refuse('consent_required', provider, app);
      // The provider refused the APP's client credentials: signing in again cannot help (B-2).
      if (e instanceof BridgeError && e.code === 'upstream_auth_failed' && e.detail.reason === 'app_credentials_rejected') return refuse('app_credentials_rejected', provider, app);
      throw e;
    }
    if (grant.refreshToken === null) return refuse('no_refresh_token', provider, app);
    // Microsoft: an absent `scope` means the scopes requested on the initial leg (documented); Google always reports it.
    const granted = grant.scope === null && provider === 'microsoft' ? requested : parseScopes(grant.scope);
    const check = granted === null ? 'missing' : checkGranted(provider, granted, requested);
    if (check === 'unknown') return refuse('scope_unknown', provider, app);
    if (check === 'missing' || granted === null) return refuse('scope_missing', provider, app);
    const who = await identityOf(deps, app, grant);
    if ('refused' in who) return refuse(who.refused, provider, app);
    const binding = await linkBindingFor(payload.a, app);
    const existing = await store.linkGet(payload.a);
    if (existing !== null) {
      if (existing.provider !== provider) return refuse('link_other_provider', provider, app);
      const before = await openLink(env, binding, existing.sealed);
      if (before === null) return refuse('link_unopenable', provider, app);
      if (before.pin !== who.pin) return refuse('identity_mismatch', provider, app);
    }
    const sealed = await sealLink(env, binding, { pin: who.pin, refreshToken: grant.refreshToken });
    await store.linkPut(payload.a, provider, who.address, sealed, granted);
    forgetAccessTokens();
    try {
      await stateCall(store, 'noteAuthFor', payload.a, 'ok', OAUTH_HEALTH_FINGERPRINT);
    } catch (e) {
      log.warn('owner_action', { cid, decision: 'link-finish', reason: 'health_note_failed', errName: errName(e) });
    }
    notice = `/owner/accounts?${new URLSearchParams({
      notice: SIGNED_IN_NOTICE, account: payload.a, kind: who.kind, grant: grantExceeds(provider, granted, requested) ? 'extra' : 'exact',
    }).toString()}`;
  } catch (e) {
    const word = e instanceof BridgeError ? e.code : 'internal';
    log.error('owner_action', { cid, decision: 'link-finish', reason: word, errName: errName(e) });
    const why = word === 'upstream_auth_failed'
      ? `${name} refused to complete the sign-in (it may not have granted every requested permission, or the sign-in took too long)`
      : `Signing in to ${name} failed`;
    return errorHtml(502, `${why} (${word}). Nothing was signed in. Start again from the accounts page and allow every permission that is asked for.`);
  }
  log.info('owner_action', { cid, decision: 'link-finish', reason: 'signed_in' });
  return seeOther(deps, notice);
}
