// The auth front (DESIGN §2.1, §2.2, §3, §5.1; SEC-51, SEC-57): edge guard (§3.1) → for POST /token the token guard (§9.10),
// forward, after(response) → the OAuth provider, whose defaultHandler routes /authorize*, /setup* and /owner*, and
// whose apiHandler for /mcp is the MCP handler behind authenticatedMcpApi (grant epoch, the owner's budget).
// app.ts adds the base headers and strips every Access-Control-* header from whatever this returns.
import type { AppDeps, RequestScope } from '../core/context';
import type { Env, ExportedHandlerWithFetch } from '../core/env';
import { htmlResponse, jsonResponse, newNonce } from '../core/http';
import { handleAuthorize } from './authorize';
import { ISSUED_TOKEN_RE, chargeRateLimit, edgeGuard, notFound } from './edge';
import { handleFavicon } from './favicon';
import { indexPage } from './pages';
import { handleOwner } from './owner';
import { buildProvider } from './provider';
import { handleSetup } from './setup';
import { guardToken } from './token-guard';

function isUnder(path: string, base: string): boolean {
  return path === base || path.startsWith(`${base}/`);
}

/** Routes the requests the provider does not own. Anything else is 404. */
async function routeDefault(req: Request, env: Env, deps: AppDeps, scope: RequestScope): Promise<Response> {
  const path = new URL(req.url).pathname;
  if (path === '/' && (req.method === 'GET' || req.method === 'HEAD')) {
    const nonce = newNonce();
    return htmlResponse(indexPage(nonce), nonce);
  }
  const icon = handleFavicon(req, path);
  if (icon !== null) return icon;
  if (isUnder(path, '/authorize')) return handleAuthorize(req, env, deps, scope);
  if (isUnder(path, '/setup')) return handleSetup(req, env, deps, scope);
  if (isUnder(path, '/owner')) return handleOwner(req, env, deps, scope);
  return notFound();
}

/**
 * The provider stores its helpers on `env.OAUTH_PROVIDER` the first time it calls a handler and reuses them for
 * every later request with that env. Give it a per-request copy so helpers never outlive the config they were
 * built from; our handlers build their own from `deps` anyway (provider.ts `oauthHelpers`).
 */
function perRequestEnv(env: Env): Env {
  return { ...env, OAUTH_PROVIDER: undefined };
}

/**
 * Own mode advertises no Client ID Metadata Document support at all (SEC-4): the provider always emits the field,
 * as `false` here, so it is dropped from the RFC 8414 document.
 */
async function adjustAuthorizationServerMetadata(req: Request, path: string, res: Response, deps: AppDeps): Promise<Response> {
  if (req.method !== 'GET' || path !== '/.well-known/oauth-authorization-server' || res.status !== 200 || deps.cfg.oauth.mode !== 'own') {
    return res;
  }
  try {
    const meta = (await res.clone().json()) as Record<string, unknown>;
    if (meta.client_id_metadata_document_supported === true) return res;
    delete meta.client_id_metadata_document_supported;
    return jsonResponse(200, meta);
  } catch {
    return res;
  }
}

/** 401 invalid_token with the provider's Bearer challenge, so the client refreshes or re-authorizes. */
function invalidToken(deps: AppDeps): Response {
  return jsonResponse(401, { error: 'invalid_token' }, {
    'WWW-Authenticate': `Bearer realm="OAuth", resource_metadata="${deps.cfg.origin}/.well-known/oauth-protected-resource/mcp", error="invalid_token", scope="mcp"`,
  });
}

/**
 * The provider's apiHandler: it runs only after the provider validated the bearer token and its audience, with the
 * grant's props in ctx.props and the token in ctx.auth. Before the MCP handler:
 *  - P-2: the grant's stamp (props.grantedAt, from the DO clock at approval) must not be older than the DO's
 *    grantsNotBefore, so revoke-all, recovery and client rotation take effect at once, everywhere, even for a
 *    grant that the eventually consistent KV listing behind those revocations missed;
 *  - R-1: the owner's /mcp budget (RL_MCP) is charged here, per grant, so only a holder of a valid token can spend
 *    it (token-less traffic is charged per address group at the edge).
 */
function authenticatedMcpApi(deps: AppDeps, scope: RequestScope, mcpApi: ExportedHandlerWithFetch<Env>): ExportedHandlerWithFetch<Env> {
  return {
    fetch: async (req, env, ctx) => {
      const cid = scope.correlationId;
      const c = ctx as unknown as { props?: unknown; auth?: { token?: unknown } };
      const token = c.auth?.token;
      const grantId = typeof token === 'string' && ISSUED_TOKEN_RE.test(token) ? (token.split(':')[1] ?? null) : null;
      const props = c.props as { grantedAt?: unknown } | null | undefined;
      const stamp = typeof props === 'object' && props !== null ? props.grantedAt : undefined;
      const grantedAt = typeof stamp === 'number' && Number.isFinite(stamp) ? stamp : 0;
      if (scope.control === undefined) scope.control = await deps.state.getControl();
      if (grantId === null || grantedAt < (scope.control.grantsNotBefore ?? 0)) {
        deps.log.warn('auth_reject', { cid, route: '/mcp', reason: grantId === null ? 'token_shape' : 'grant_stale', status: 401 });
        return invalidToken(deps);
      }
      const limited = await chargeRateLimit(deps.env.RL_MCP, `grant:${grantId}`, deps, { cid, route: '/mcp', method: req.method, reason: 'grant' });
      if (limited !== null) return limited;
      // D6b: the grant the tool layer binds fan-out cursors to (SEC-89); set only once the grant passed its checks.
      scope.grantId = grantId;
      return mcpApi.fetch(req, env, ctx);
    },
  };
}

export function createAuthFront(
  deps: AppDeps,
  mcpApi: ExportedHandlerWithFetch<Env>,
  scope: RequestScope,
): { fetch: (req: Request, env: Env, ctx: ExecutionContext) => Promise<Response> } {
  const defaultHandler: ExportedHandler<Env> = {
    fetch: async (req, env) => routeDefault(req as Request, env, deps, scope),
  };
  const provider = buildProvider(deps, authenticatedMcpApi(deps, scope, mcpApi), defaultHandler);
  return {
    fetch: async (req: Request, env: Env, ctx: ExecutionContext): Promise<Response> => {
      const blocked = await edgeGuard(req, deps, scope);
      if (blocked !== null) return blocked;
      const providerEnv = perRequestEnv(env);
      const path = new URL(req.url).pathname;

      if (path === '/token' && req.method === 'POST') {
        const guarded = await guardToken(req, deps, {
          control: scope.control, cid: scope.correlationId, ...(scope.tokenLimited !== undefined ? { limited: scope.tokenLimited } : {}),
        });
        if ('response' in guarded) return guarded.response;
        let res: Response;
        try {
          res = await provider.fetch(guarded.forward, providerEnv, ctx);
        } catch (e) {
          // The provider failed without answering: treat it as a 500 so the code claim is released.
          await guarded.after(new Response(null, { status: 500 }));
          throw e;
        }
        await guarded.after(res);
        return res;
      }

      const res = await provider.fetch(req, providerEnv, ctx);
      return adjustAuthorizationServerMetadata(req, path, res, deps);
    },
  };
}
