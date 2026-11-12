// Linking a work mail account (DESIGN §14.3): SWITCHED OFF in the interim (GATEWAY-P4b plan §3, "Interim linking UI").
//
// Links now live in the per-account `links` table, and the method that records a link's narrowed scopes ships one
// deploy before the phase that writes links again (GATEWAY-DESIGN §13.1). Until then no code path may create a link,
// so every route of the flow answers 409 with LINKING_PAUSED_TEXT and changes nothing (no provider request, no
// storage write). The routes keep the protections that still apply:
//
//   GET  /owner/link/start      owner session required (no session → 303 to the login page), then 409
//   GET  /owner/link/callback   the provider's redirect carries no session (SameSite=Strict): 409, nothing is read
//   POST /owner/link/finish     our Origin (403 otherwise) and the owner session (401 otherwise), then 409
//
// The method checks stay in owner.ts's router (405). Unlinking is an ordinary owner action (owner.ts), on `links`.
import type { AppDeps, RequestScope } from '../core/context';
import type { Env } from '../core/env';
import { baseHeaders, htmlResponse, newNonce } from '../core/http';
import { isSameOrigin } from './edge';
import { errorPage } from './pages';
import { readOwnerSession } from './session';

/** The answer of every link route until linking returns. */
export const LINKING_PAUSED_TEXT = 'Linking a work account returns in a later update. Nothing was linked.';
/** The status of that answer. */
export const LINKING_PAUSED_STATUS = 409;

function seeOther(deps: AppDeps, path: string): Response {
  const h = baseHeaders();
  h.set('Location', `${deps.cfg.origin}${path}`);
  return new Response(null, { status: 303, headers: h });
}

function errorHtml(status: number, message: string): Response {
  const nonce = newNonce();
  return htmlResponse(errorPage(message, nonce, { href: '/owner', text: 'Open the owner page' }), nonce, { status });
}

function paused(deps: AppDeps, scope: RequestScope, step: 'start' | 'callback' | 'finish'): Response {
  deps.log.info('owner_action', { cid: scope.correlationId, decision: `link-${step}`, reason: 'linking_paused' });
  return errorHtml(LINKING_PAUSED_STATUS, LINKING_PAUSED_TEXT);
}

export async function linkStart(req: Request, _url: URL, _env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const session = await readOwnerSession(req, deps);
  if (session === null) return seeOther(deps, '/owner/login');
  return paused(deps, scope, 'start');
}

/** The provider's redirect: no session is available here (SameSite=Strict), and nothing in the request is used. */
export async function linkCallback(_url: URL, deps: AppDeps, scope: RequestScope): Promise<Response> {
  return paused(deps, scope, 'callback');
}

export async function linkFinish(req: Request, _env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const { cfg, log } = deps;
  if (!isSameOrigin(req, cfg)) {
    log.warn('owner_action', { cid: scope.correlationId, reason: 'origin' });
    return errorHtml(403, 'Cross-origin request refused.');
  }
  const session = await readOwnerSession(req, deps);
  if (session === null) return errorHtml(401, 'Your owner session has ended. Sign in on the owner page.');
  return paused(deps, scope, 'finish');
}
