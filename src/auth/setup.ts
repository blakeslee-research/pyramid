// First-time enrollment and recovery (DESIGN §2.3, §2.4; SEC-7, SEC-8, SEC-53, SEC-54).
// Open only while SETUP_TOKEN is set and strong (config.ts setupTokenStrength; a weak token counts as none) and
// sha256(SETUP_TOKEN) differs from the DO's consumedSetupHash. Completing setup is one DO transaction (replace every
// credential, consume the hash, delete every owner session, disarm, advance grantsNotBefore); then every grant of
// the owner is revoked from KV (hygiene) and a session minted.
//
// Strangers cannot tell open from closed (review R-7): GET /setup is the same static page in every state, and a
// setup attempt while closed is answered exactly like a wrong token (same status and body, the same lockout
// accounting and the same Durable Object calls). Guessing is bounded per address group (5 failures / 60 min, IPv6
// grouped by /56) AND globally (review R-6): at most 50 failures / 60 min across all addresses, counted per
// configured token, after which every attempt is refused for 60 minutes. Rotating SETUP_TOKEN gives a fresh global
// budget at once, which strangers cannot do, so they cannot block a correct token for good (DESIGN §2.3).
import type { AppDeps, RequestScope } from '../core/context';
import { SETUP_TOKEN_MIN_LENGTH, setupTokenStrength } from '../core/config';
import { randomToken, sha256Hex, timingSafeEqualStr } from '../core/crypto';
import type { Env } from '../core/env';
import { setupToken } from '../core/secrets';
import { htmlResponse, jsonResponse, newNonce } from '../core/http';
import { errName, jsonPostGate, methodNotAllowed, notFound, readJsonObject } from './edge';
import { ipKey } from './ip';
import { setupPage } from './pages';
import { checkRegistration, credentialName, registrationOptions } from './passkey';
import { oauthHelpers, revokeAllOwnerGrants } from './provider';
import { createOwnerSession } from './session';

export const SETUP_TOKEN_MIN = SETUP_TOKEN_MIN_LENGTH;
const SETUP_BODY_MAX = 16 * 1024;
/**
 * What a supplied token is compared with while enrollment is closed (never matches: the result is also gated).
 * Created on first use inside a request and cached per isolate: Workers forbid generating random values in the
 * global scope, so a module-level randomToken() stops the Worker from starting.
 */
let closedComparand: string | undefined;
function closedComparandValue(): string {
  closedComparand ??= randomToken(36);
  return closedComparand;
}

type SetupState =
  | { open: true; token: string; hash: string; globalKey: string }
  | { open: false; globalKey: string; weak: boolean };

/**
 * Open or closed, with the same work either way: one DO read and one hash. The global failure budget is keyed by
 * the configured token, so a new token (the owner's recovery move) starts with a fresh budget.
 */
async function setupState(deps: AppDeps): Promise<SetupState> {
  const token = setupToken(deps.env);
  const enrollment = await deps.state.getEnrollment();
  const strength = setupTokenStrength(token);
  const hash = await sha256Hex(typeof token === 'string' ? token : '');
  if (strength !== 'strong' || typeof token !== 'string') return { open: false, globalKey: 'token:none', weak: strength === 'weak' };
  const globalKey = `token:${hash.slice(0, 32)}`;
  return enrollment.consumedSetupHash === hash ? { open: false, globalKey, weak: false } : { open: true, token, hash, globalKey };
}

export async function handleSetup(req: Request, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const path = new URL(req.url).pathname;
  if (path === '/setup') {
    if (req.method !== 'GET') return methodNotAllowed('GET');
    // Static: the same page whether or not enrollment is open.
    const nonce = newNonce();
    return htmlResponse(setupPage(nonce), nonce);
  }
  if (path === '/setup/options' || path === '/setup/verify') {
    if (req.method !== 'POST') return methodNotAllowed('POST');
    const st = await setupState(deps);
    return path === '/setup/options' ? setupOptions(req, deps, scope, st) : setupVerify(req, env, deps, scope, st);
  }
  return notFound();
}

type TokenCheck =
  | { ok: true; ip: string; body: Record<string, unknown>; open: { token: string; hash: string } }
  | { ok: false; response: Response };

/**
 * Gate, the per-address-group and global setup lockouts, body, then a constant-time token compare. A wrong token,
 * and any attempt while enrollment is closed, counts against both. Identical in the open and closed states.
 */
async function checkToken(req: Request, deps: AppDeps, scope: RequestScope, st: SetupState): Promise<TokenCheck> {
  const { log, state } = deps;
  const cid = scope.correlationId;
  const gate = jsonPostGate(req, deps.cfg);
  if (gate !== null) {
    log.warn('setup', { cid, reason: 'gate', status: gate.status });
    return { ok: false, response: gate };
  }
  const ip = await ipKey(scope.clientIp);
  const [lock, globalLock] = await Promise.all([state.lockoutStatus('setup', ip), state.lockoutStatus('setup-global', st.globalKey)]);
  if (lock.locked || globalLock.locked) {
    const own = lock.locked;
    log.warn('setup', { cid, reason: own ? 'locked' : 'locked_global' });
    const retry = String(Math.max(1, own ? lock.retryAfterSec : globalLock.retryAfterSec));
    return { ok: false, response: jsonResponse(429, { error: own ? 'locked' : 'setup_locked', retryAfterSec: Number(retry) }, { 'Retry-After': retry }) };
  }
  const body = await readJsonObject(req, SETUP_BODY_MAX);
  if (!body.ok) return { ok: false, response: jsonResponse(400, { error: body.reason === 'too_large' ? 'too_large' : 'invalid_request' }) };
  const supplied = body.value.setupToken;
  const expected = st.open ? st.token : closedComparandValue();
  const equal = typeof supplied === 'string' && supplied.length <= 512 && (await timingSafeEqualStr(supplied, expected));
  if (!equal || !st.open) {
    await Promise.all([state.recordFailure('setup', ip), state.recordFailure('setup-global', st.globalKey)]);
    // Only the owner reads the Worker log: a weak configured token is reported there, never to the caller.
    log.warn('setup', { cid, reason: !st.open && st.weak ? 'setup_token_weak' : 'bad_token' });
    return { ok: false, response: jsonResponse(403, { error: 'invalid_setup_token' }) };
  }
  return { ok: true, ip, body: body.value, open: { token: st.token, hash: st.hash } };
}

async function setupOptions(req: Request, deps: AppDeps, scope: RequestScope, st: SetupState): Promise<Response> {
  const checked = await checkToken(req, deps, scope, st);
  if (!checked.ok) return checked.response;
  const options = await registrationOptions(deps, 'register', checked.open.hash, checked.ip);
  deps.log.info('setup', { cid: scope.correlationId, reason: 'options' });
  return jsonResponse(200, { options });
}

async function setupVerify(req: Request, env: Env, deps: AppDeps, scope: RequestScope, st: SetupState): Promise<Response> {
  const { log, state } = deps;
  const cid = scope.correlationId;
  const checked = await checkToken(req, deps, scope, st);
  if (!checked.ok) return checked.response;
  const reg = await checkRegistration(deps, checked.body.response, 'register', checked.open.hash);
  if (!reg.ok) {
    log.warn('setup', { cid, reason: `registration_${reg.reason}` });
    return jsonResponse(400, { error: 'registration_failed' });
  }
  const credential = { ...reg.credential, name: credentialName(checked.body.name, deps.now()) };
  const outcome = await state.enrollCredential({ mode: 'setup', setupHash: checked.open.hash, credential });
  if (!outcome.ok) {
    log.warn('setup', { cid, reason: outcome.reason });
    return jsonResponse(409, { error: outcome.reason });
  }
  await state.clearFailures('setup', checked.ip);
  // The enrollment transaction already invalidated every earlier grant (grantsNotBefore); revoking them from KV is
  // hygiene (KV listing is eventually consistent, so it may miss a grant created moments ago; the epoch does not).
  let notice = 'enrolled';
  try {
    const revoked = await revokeAllOwnerGrants(oauthHelpers(deps, env));
    log.info('setup', { cid, reason: 'enrolled', count: revoked });
  } catch (e) {
    // The enrollment stands and the grants are already invalid; the owner is told to revoke from the owner page.
    notice = 'revoke-failed';
    log.error('internal_error', { cid, route: '/setup/verify', reason: 'grant_revoke_failed', errName: errName(e) });
  }
  const session = await createOwnerSession(deps);
  return jsonResponse(200, { redirectTo: `/owner/security?notice=${notice}` }, { 'Set-Cookie': session.setCookie });
}
