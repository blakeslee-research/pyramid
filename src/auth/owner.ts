// /owner* (DESIGN §3 route table, §2.1, §2.5; SEC-9, SEC-45, SEC-48, SEC-55).
// Sign-in is a passkey assertion that mints a fresh session; every state-changing endpoint requires the session,
// Origin = cfg.origin and the session's CSRF token (forms: x-www-form-urlencoded; WebAuthn: application/json).
// Owner forms also carry a single-use action token, claimed in the DO on use, so a reloaded result page or a stale
// form cannot repeat an action. Nothing here can change the allowlist, capability flags, policies or limits. The one
// stored preference it sets, where mail_update's `remove` sends mail (Archive or Trash, owner decision 44), widens
// nothing: agents can already reach both folders with `trash` and `moveTo`, and neither deletes anything.
import type { AppDeps, RequestScope } from '../core/context';
import type { Env } from '../core/env';
import { FAMILIES, isLinkable, LINKED_FAMILY, LINKED_PROVIDERS } from '../core/config';
import { stateCall, type LinkInfo, type MailRemoveTarget } from '../core/state';
import { isStateMethodMissing } from '../gateway/account-state';
import { forgetAccessTokens } from '../gateway/oauth/access';
import { PROVIDER_NAMES } from '../gateway/oauth/providers';
import { linkCallback, linkFinish, linkStart } from './link-account';
import { sha256Hex } from '../core/crypto';
import { baseHeaders, htmlResponse, jsonResponse, newNonce } from '../core/http';
import { LIMITS } from '../core/limits';
import type { OAuthHelpers } from '@cloudflare/workers-oauth-provider';
import {
  errName, hasMediaType, isSameOrigin, jsonPostGate, methodNotAllowed, notFound, readJsonObject, readTextLimited,
} from './edge';
import { ipKey } from './ip';
import {
  NOTICES, clientCreatedPage, errorPage, loginPage, ownerPage, type AccountHealthView, type LinkedAccountView, type OwnerGrantView,
  type RegisteredRedirectsView,
} from './pages';
import { authenticationOptions, checkAuthentication, checkRegistration, credentialName, registrationOptions } from './passkey';
import { OWNER_USER_ID, oauthHelpers, revokeAllOwnerGrants } from './provider';
import {
  clearSessionCookie, createOwnerSession, endOwnerSession, issueActionToken, readOwnerSession, verifyActionToken, verifyCsrf,
  type OwnerSession,
} from './session';

/** Login challenges are not tied to a browser transaction; they are stateless, single use (claimed) and 300 s. */
export const LOGIN_BIND = 'owner-login';
/** Shown for a resubmitted (reloaded) or otherwise stale owner form; nothing was changed. */
export const STALE_FORM_MESSAGE = 'This owner form was already submitted, so nothing was changed this time. If you just created or rotated the OAuth client, the client ID and secret you were shown are still the current ones. Open the owner page again to continue.';
const ACTION_BODY_MAX = 4096;
const SMALL_JSON_MAX = 2048;
const WEBAUTHN_JSON_MAX = 16 * 1024;
const GRANT_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const CREDENTIAL_ID_RE = /^[A-Za-z0-9_-]{1,512}$/;
const BACKUP_PATH_RE = /^\/owner\/backup\/([1-9][0-9]{0,15})$/;
export const OWNER_ACTIONS = [
  'logout', 'client-rotate', 'grant-revoke', 'grants-revoke-all', 'kill-on', 'kill-off', 'circuit-reset',
  'passkey-delete', 'connect-arm', 'connect-disarm', 'linked-unlink', 'mail-remove-archive', 'mail-remove-trash',
] as const;
export type OwnerAction = (typeof OWNER_ACTIONS)[number];

export async function handleOwner(req: Request, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname;
  const m = req.method;
  switch (path) {
    case '/owner/login': {
      if (m !== 'GET') return methodNotAllowed('GET');
      const nonce = newNonce();
      return htmlResponse(loginPage(nonce, url.searchParams.get('notice') === 'session-expired' ? 'session-expired' : null), nonce);
    }
    case '/owner/login/options': return m === 'POST' ? loginOptions(req, deps, scope) : methodNotAllowed('POST');
    case '/owner/login/verify': return m === 'POST' ? loginVerify(req, deps, scope) : methodNotAllowed('POST');
    case '/owner': return m === 'GET' ? dashboard(req, url, env, deps, scope) : methodNotAllowed('GET');
    case '/owner/action': return m === 'POST' ? ownerAction(req, env, deps, scope) : methodNotAllowed('POST');
    case '/owner/passkeys/options': return m === 'POST' ? passkeyOptions(req, deps, scope) : methodNotAllowed('POST');
    case '/owner/passkeys/verify': return m === 'POST' ? passkeyVerify(req, deps, scope) : methodNotAllowed('POST');
    // Linking a work mail account (link-account.ts, DESIGN §14.3).
    case '/owner/link/start': return m === 'GET' ? linkStart(req, url, env, deps, scope) : methodNotAllowed('GET');
    case '/owner/link/callback': return m === 'GET' ? linkCallback(url, deps, scope) : methodNotAllowed('GET');
    case '/owner/link/finish': return m === 'POST' ? linkFinish(req, env, deps, scope) : methodNotAllowed('POST');
    default: {
      const b = BACKUP_PATH_RE.exec(path);
      if (b !== null) return m === 'GET' ? backupDownload(req, Number(b[1]), deps, scope) : methodNotAllowed('GET');
      return notFound();
    }
  }
}

/** 303 See Other to a path on our own origin, with base headers. */
function seeOther(deps: AppDeps, path: string, setCookie?: string): Response {
  const h = baseHeaders();
  h.set('Location', `${deps.cfg.origin}${path}`);
  if (setCookie !== undefined) h.append('Set-Cookie', setCookie);
  return new Response(null, { status: 303, headers: h });
}

function errorHtml(status: number, message: string): Response {
  const nonce = newNonce();
  return htmlResponse(errorPage(message, nonce), nonce, { status });
}

// ----- sign-in -----

async function loginOptions(req: Request, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const gate = jsonPostGate(req, deps.cfg);
  if (gate !== null) return gate;
  const body = await readJsonObject(req, SMALL_JSON_MAX);
  if (!body.ok) return jsonResponse(400, { error: 'invalid_request' });
  const ip = await ipKey(scope.clientIp);
  const lock = await deps.state.lockoutStatus('passkey', ip);
  if (lock.locked) {
    const retry = String(Math.max(1, lock.retryAfterSec));
    return jsonResponse(429, { error: 'locked', retryAfterSec: Number(retry) }, { 'Retry-After': retry });
  }
  // The same answer whether or not (and how many) passkeys are enrolled (review R-7): a stateless challenge and no
  // allowCredentials (every passkey is a discoverable credential). Nothing is stored (review R-3).
  const options = await authenticationOptions(deps, 'login', LOGIN_BIND, ip);
  return jsonResponse(200, { options });
}

async function loginVerify(req: Request, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { log } = deps;
  const cid = scope.correlationId;
  const gate = jsonPostGate(req, deps.cfg);
  if (gate !== null) return gate;
  const body = await readJsonObject(req, WEBAUTHN_JSON_MAX);
  if (!body.ok) return jsonResponse(400, { error: body.reason === 'too_large' ? 'too_large' : 'invalid_request' });
  const outcome = await checkAuthentication(deps, body.value.response, 'login', LOGIN_BIND, await ipKey(scope.clientIp));
  if (!outcome.ok) {
    log.warn('passkey', { cid, decision: 'login', reason: outcome.reason });
    if (outcome.reason === 'locked') {
      const retry = String(Math.max(1, outcome.retryAfterSec));
      return jsonResponse(429, { error: 'locked', retryAfterSec: Number(retry) }, { 'Retry-After': retry });
    }
    return jsonResponse(403, { error: 'invalid_assertion' });
  }
  // Never carry a pre-existing session id across a login.
  await endOwnerSession(req, deps);
  const session = await createOwnerSession(deps);
  log.info('passkey', { cid, decision: 'login' });
  return jsonResponse(200, { redirectTo: '/owner' }, { 'Set-Cookie': session.setCookie });
}

// ----- dashboard -----

async function dashboard(req: Request, url: URL, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const session = await readOwnerSession(req, deps);
  if (session === null) return seeOther(deps, '/owner/login');
  const { cfg, state } = deps;
  const control = scope.control ?? (await state.getControl());
  const api = oauthHelpers(deps, env);
  const [grantPage, creds, audit, backups, storage, registered] = await Promise.all([
    api.listUserGrants(OWNER_USER_ID, { limit: 100 }),
    state.listCredentials(),
    state.listAudit(100),
    state.listBackups(100),
    // Display only: a failure shows "unavailable" instead of failing the page.
    state.storageStats().catch((e: unknown) => {
      deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'storage_stats_failed', errName: errName(e) });
      return null;
    }),
    registeredRedirects(api, cfg.oauth.mode, control.oauthClientId, deps, scope),
  ]);
  // Linked work accounts, from the per-account `links` table (display only: a failure shows "status unavailable"). The
  // account id of a work account of kind p is p (m365, gmail); a legacy `linked_accounts` row is never read.
  let links: LinkInfo[] | null = null;
  try {
    links = await state.linkList();
  } catch (e) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'linked_list_failed', errName: errName(e) });
  }
  // Per-account health (display only: a failure shows "unavailable"). Until the data path records it, there is none.
  let health: AccountHealthView[] | null = null;
  try {
    health = (await state.healthFor(['icloud'])).map((x) => ({
      account: x.account, lastOkAt: x.lastOkAt, lastErrorCode: x.lastErrorCode, lastErrorAt: x.lastErrorAt,
    }));
  } catch (e) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'health_failed', errName: errName(e) });
  }
  // Where mail_update's `remove` sends mail (owner decision 44). Display only: when it cannot be read (or is neither
  // value), the page says "unavailable" and offers no switch.
  let mailRemove: MailRemoveTarget | null = null;
  try {
    const to: unknown = await stateCall(state, 'getMailRemoveDefault');
    if (to === 'archive' || to === 'trash') mailRemove = to;
    else deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'mail_remove_read_failed' });
  } catch (e) {
    deps.log.warn('owner_action', {
      cid: scope.correlationId, reason: isStateMethodMissing(e) ? 'state_method_missing' : 'mail_remove_read_failed', errName: errName(e),
    });
  }
  const linked: LinkedAccountView[] = LINKED_PROVIDERS.map((p) => {
    const l = links?.find((x) => x.account === p);
    return {
      provider: p, name: PROVIDER_NAMES[p], address: cfg.linked[p]?.address ?? null, linkable: isLinkable(cfg, p),
      enabled: cfg.effective[LINKED_FAMILY[p]] === true,
      link: l === undefined ? null : { address: l.address, linkedAt: l.linkedAt, updatedAt: l.updatedAt },
      linkStateUnavailable: links === null,
    };
  });
  const grants: OwnerGrantView[] = grantPage.items
    .map((g) => ({
      id: String(g.id),
      clientId: String(g.clientId),
      scope: Array.isArray(g.scope) ? g.scope.map(String) : [],
      createdAt: Number(g.createdAt) * 1000,
      expiresAt: typeof g.expiresAt === 'number' ? g.expiresAt * 1000 : null,
    }))
    .sort((a, b) => b.createdAt - a.createdAt);
  const noticeParam = url.searchParams.get('notice');
  const notice = noticeParam !== null && Object.prototype.hasOwnProperty.call(NOTICES, noticeParam) ? noticeParam : null;
  const nonce = newNonce();
  const html = ownerPage({
    now: deps.now(),
    csrf: session.csrf,
    actionToken: await issueActionToken(session),
    sessionExpiresAt: session.expiresAt,
    hostname: cfg.hostname,
    control,
    notice,
    mode: cfg.oauth.mode,
    cimdClientIds: cfg.oauth.cimdClientIds,
    redirectUris: cfg.oauth.redirectUris,
    registeredRedirects: registered,
    grants,
    grantsTruncated: grantPage.cursor !== undefined,
    passkeys: creds.map((c) => ({ id: c.id, name: c.name, createdAt: c.createdAt, lastUsedAt: c.lastUsedAt })),
    families: FAMILIES.map((f) => ({ family: f, flag: cfg.flags[f], effective: cfg.effective[f] })),
    allowlist: [...cfg.allowlist].sort(),
    writableSharedCalendars: [...cfg.calendarWriteShared].sort(),
    ip: { enforce: cfg.ip.enforce, cidrs: cfg.ip.cidrs },
    limits: { ...cfg.limits, imapMaxConnections: cfg.imapMaxConnections },
    timeZone: cfg.timeZone,
    problems: cfg.problems,
    audit,
    backups,
    storage,
    linked,
    health,
    mailRemove,
  }, nonce);
  return htmlResponse(html, nonce);
}

/**
 * Own mode: the redirect URIs actually registered on the active client. They are fixed when the client is created
 * (rotateClient), so a later change of OAUTH_EXTRA_REDIRECT_URI only takes effect after a rotation; the page shows the
 * registered list and warns when it differs from the configured one. CIMD mode has no client of ours: null.
 */
async function registeredRedirects(api: OAuthHelpers, mode: 'own' | 'cimd', clientId: string | null, deps: AppDeps,
  scope: RequestScope): Promise<RegisteredRedirectsView | null> {
  if (mode !== 'own') return null;
  if (clientId === null) return { state: 'no_client' };
  try {
    const client = await api.lookupClient(clientId);
    if (client === null) return { state: 'client_missing' };
    const uris = Array.isArray(client.redirectUris) ? client.redirectUris.filter((u): u is string => typeof u === 'string') : [];
    return { state: 'registered', uris };
  } catch (e) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'client_lookup_failed', errName: errName(e) });
    return { state: 'lookup_failed' };
  }
}

// ----- actions -----

async function ownerAction(req: Request, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { cfg, log, state } = deps;
  const cid = scope.correlationId;
  if (!isSameOrigin(req, cfg)) {
    log.warn('owner_action', { cid, reason: 'origin' });
    return errorHtml(403, 'Cross-origin request refused.');
  }
  const session = await readOwnerSession(req, deps);
  if (session === null) return seeOther(deps, '/owner/login?notice=session-expired');
  if (!hasMediaType(req, 'application/x-www-form-urlencoded')) {
    log.warn('owner_action', { cid, reason: 'content_type' });
    return errorHtml(400, 'Unsupported request.');
  }
  const text = await readTextLimited(req, ACTION_BODY_MAX);
  if (text === null) return errorHtml(400, 'Unsupported request.');
  const params = new URLSearchParams(text);
  if (!(await verifyCsrf(params.get('csrf'), session, req, deps))) {
    log.warn('owner_action', { cid, reason: 'csrf' });
    return errorHtml(403, 'This page is out of date. Reload the owner page and try again.');
  }
  const action = params.get('action');
  if (action === null || !(OWNER_ACTIONS as readonly string[]).includes(action)) return errorHtml(400, 'Unknown action.');
  // Single use: the page's action token must be this session's and unused; it is claimed before anything changes.
  // A browser "resubmit" of a result page (e.g. the one showing a new client secret) therefore changes nothing.
  const at = params.get('at');
  const stale = (): Response => {
    log.warn('owner_action', { cid, reason: 'stale_form' });
    const nonce = newNonce();
    return htmlResponse(errorPage(STALE_FORM_MESSAGE, nonce, { href: '/owner', text: 'Open the owner page' }), nonce, { status: 409 });
  };
  if (!(await verifyActionToken(at, session))) return stale();
  const claimTtl = Math.max(60, Math.ceil((session.expiresAt - deps.now()) / 1000) + 60);
  if (!(await state.claimUse('owner-action', await sha256Hex(at ?? ''), claimTtl))) return stale();
  log.info('owner_action', { cid, decision: action });
  const api = oauthHelpers(deps, env);
  switch (action as OwnerAction) {
    case 'logout':
      await endOwnerSession(req, deps);
      return seeOther(deps, '/owner/login', clearSessionCookie());
    case 'client-rotate':
      return rotateClient(api, deps, scope);
    case 'grant-revoke': {
      const grantId = params.get('grantId') ?? '';
      if (!GRANT_ID_RE.test(grantId)) return seeOther(deps, '/owner?notice=grant-invalid');
      await api.revokeGrant(grantId, OWNER_USER_ID);
      return seeOther(deps, '/owner?notice=grant-revoked');
    }
    case 'grants-revoke-all': {
      // The guarantee: every grant stamped so far is invalid at once, even one KV listing has not caught up with
      // (P-2). Deleting the listed grants from KV is hygiene.
      await state.advanceGrantsNotBefore();
      const n = await revokeAllOwnerGrants(api);
      log.info('owner_action', { cid, decision: 'grants-revoke-all', count: n });
      return seeOther(deps, '/owner?notice=grants-revoked');
    }
    case 'kill-on':
      await state.setKillSwitch(true);
      return seeOther(deps, '/owner?notice=kill-on');
    case 'kill-off':
      await state.setKillSwitch(false);
      return seeOther(deps, '/owner?notice=kill-off');
    // Where mail_update's `remove` sends mail (owner decision 44): one action per value, nothing read from the form.
    case 'mail-remove-archive':
      await stateCall(state, 'setMailRemoveDefault', 'archive');
      return seeOther(deps, '/owner?notice=mail-remove-archive');
    case 'mail-remove-trash':
      await stateCall(state, 'setMailRemoveDefault', 'trash');
      return seeOther(deps, '/owner?notice=mail-remove-trash');
    case 'circuit-reset':
      await state.resetCircuitFor('icloud');
      return seeOther(deps, '/owner?notice=circuit-reset');
    case 'passkey-delete': {
      const id = params.get('credentialId') ?? '';
      if (!CREDENTIAL_ID_RE.test(id) || !(await state.listCredentials()).some((c) => c.id === id)) {
        return seeOther(deps, '/owner?notice=passkey-unknown');
      }
      return seeOther(deps, (await state.deleteCredential(id)) ? '/owner?notice=passkey-deleted' : '/owner?notice=passkey-last');
    }
    case 'connect-arm':
      await state.armConnect(deps.now() + LIMITS.connectArmMs);
      return seeOther(deps, '/owner?notice=armed');
    case 'connect-disarm':
      await state.disarmConnect();
      return seeOther(deps, '/owner?notice=disarmed');
    case 'linked-unlink': {
      const p = params.get('provider');
      if (p !== 'm365' && p !== 'gmail') return seeOther(deps, '/owner?notice=link-invalid');
      const removed = await state.linkDelete(p);
      forgetAccessTokens();
      return seeOther(deps, removed ? `/owner?notice=unlinked-${p}` : '/owner?notice=unlink-none');
    }
  }
}

/**
 * Creates the pre-registered confidential client (DESIGN §2.1 step 1: no tokenEndpointAuthMethod, so Basic and
 * post both work), pins it in the DO, then deletes the previous client (which revokes its grants). The plaintext
 * secret exists only in this response.
 */
async function rotateClient(api: OAuthHelpers, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { cfg, log, state } = deps;
  const cid = scope.correlationId;
  const previous = (await state.getControl()).oauthClientId;
  const created = await api.createClient({
    redirectUris: [...cfg.oauth.redirectUris],
    clientName: 'Claude',
    grantTypes: ['authorization_code', 'refresh_token'],
    responseTypes: ['code'],
  });
  if (typeof created.clientSecret !== 'string' || created.clientSecret.length === 0) {
    await api.deleteClient(created.clientId);
    throw new Error('createClient returned no secret');
  }
  await state.setOAuthClientId(created.clientId);
  // Every earlier grant (of any client) stops working at once; deleting the old client below also revokes its
  // grants from KV, but that relies on an eventually consistent listing (P-2).
  await state.advanceGrantsNotBefore();
  let removalFailed = false;
  if (previous !== null && previous !== created.clientId) {
    try {
      await api.deleteClient(previous);
    } catch (e) {
      removalFailed = true;
      log.error('internal_error', { cid, route: '/owner/action', reason: 'old_client_delete_failed', errName: errName(e) });
    }
  }
  const nonce = newNonce();
  return htmlResponse(clientCreatedPage({
    clientId: created.clientId,
    clientSecret: created.clientSecret,
    rotated: previous !== null,
    oldClientRemovalFailed: removalFailed,
  }, nonce), nonce);
}

// ----- adding a passkey -----

type JsonSessionCheck = { ok: true; session: OwnerSession; body: Record<string, unknown> } | { ok: false; response: Response };

async function jsonWithCsrf(req: Request, deps: AppDeps, scope: RequestScope, maxBytes: number): Promise<JsonSessionCheck> {
  const gate = jsonPostGate(req, deps.cfg);
  if (gate !== null) return { ok: false, response: gate };
  const session = await readOwnerSession(req, deps);
  if (session === null) return { ok: false, response: jsonResponse(401, { error: 'no_session' }) };
  const body = await readJsonObject(req, maxBytes);
  if (!body.ok) return { ok: false, response: jsonResponse(400, { error: body.reason === 'too_large' ? 'too_large' : 'invalid_request' }) };
  if (!(await verifyCsrf(body.value.csrf, session, req, deps))) {
    deps.log.warn('owner_action', { cid: scope.correlationId, reason: 'csrf' });
    return { ok: false, response: jsonResponse(403, { error: 'csrf' }) };
  }
  return { ok: true, session, body: body.value };
}

async function passkeyOptions(req: Request, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const checked = await jsonWithCsrf(req, deps, scope, SMALL_JSON_MAX);
  if (!checked.ok) return checked.response;
  const options = await registrationOptions(deps, 'add-passkey', checked.session.tokenHash, await ipKey(scope.clientIp));
  return jsonResponse(200, { options });
}

async function passkeyVerify(req: Request, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { log, state } = deps;
  const cid = scope.correlationId;
  const checked = await jsonWithCsrf(req, deps, scope, WEBAUTHN_JSON_MAX);
  if (!checked.ok) return checked.response;
  const reg = await checkRegistration(deps, checked.body.response, 'add-passkey', checked.session.tokenHash);
  if (!reg.ok) {
    log.warn('passkey', { cid, decision: 'add', reason: reg.reason });
    return jsonResponse(400, { error: 'registration_failed' });
  }
  const outcome = await state.enrollCredential({ mode: 'add', credential: { ...reg.credential, name: credentialName(checked.body.name, deps.now()) } });
  if (!outcome.ok) {
    log.warn('passkey', { cid, decision: 'add', reason: outcome.reason });
    return jsonResponse(409, { error: outcome.reason });
  }
  log.info('owner_action', { cid, decision: 'passkey-add' });
  return jsonResponse(200, { redirectTo: '/owner?notice=passkey-added' });
}

// ----- backups -----

async function backupDownload(req: Request, id: number, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const session = await readOwnerSession(req, deps);
  if (session === null) return seeOther(deps, '/owner/login');
  if (!Number.isSafeInteger(id) || id < 1) return notFound();
  const backup = await deps.state.getBackup(id);
  if (backup === null) return notFound();
  const isEvent = backup.meta.kind === 'event';
  const h = baseHeaders();
  h.set('Content-Type', isEvent ? 'text/calendar; charset=utf-8' : 'text/vcard; charset=utf-8');
  h.set('Content-Disposition', `attachment; filename="backup-${id}.${isEvent ? 'ics' : 'vcf'}"`);
  // Third-party content: never rendered as a document of our origin.
  h.set('Content-Security-Policy', "default-src 'none'; sandbox");
  h.set('X-Frame-Options', 'DENY');
  deps.log.info('owner_action', { cid: scope.correlationId, decision: 'backup-download' });
  return new Response(backup.body, { status: 200, headers: h });
}
