// OAuth provider wiring (DESIGN §2.1, §5.1, Appendix A). @cloudflare/workers-oauth-provider@1.2.4, combined
// OAuthProvider shape: /mcp is the protected apiRoute, /token and the RFC 8414/9728 metadata are served by the
// library, and everything else goes to our defaultHandler (front.ts). No clientRegistrationEndpoint ⇒ no DCR.
import { OAuthProvider, getOAuthApi, type OAuthHelpers, type OAuthProviderOptions } from '@cloudflare/workers-oauth-provider';
import type { AppDeps } from '../core/context';
import type { Env, ExportedHandlerWithFetch } from '../core/env';
import { textResponse } from '../core/http';

export const SCOPE_MCP = 'mcp';
export const OWNER_USER_ID = 'owner';

/**
 * Provider options for the current config. Endpoints are absolute URLs on `cfg.origin` so issuer and endpoint
 * metadata never derive from request data (the edge guard pins the host as well). `onError` logs only
 * `{status, code}`: the library's default handler would print error descriptions.
 */
export function providerOptions(
  deps: AppDeps,
  mcpApi: ExportedHandlerWithFetch<Env>,
  defaultHandler: ExportedHandler<Env>,
): OAuthProviderOptions<Env> {
  const { cfg, log } = deps;
  return {
    apiRoute: '/mcp',
    apiHandler: mcpApi,
    defaultHandler,
    authorizeEndpoint: `${cfg.origin}/authorize`,
    tokenEndpoint: `${cfg.origin}/token`,
    scopesSupported: [SCOPE_MCP, 'offline_access'],
    requiredScopes: [SCOPE_MCP],
    resourceMetadata: { resource: cfg.resource, authorization_servers: [cfg.origin] },
    accessTokenTTL: cfg.oauth.accessTokenTtl,
    refreshTokenTTL: cfg.oauth.refreshTokenTtl,
    refreshTokenIdleTTL: cfg.oauth.refreshTokenIdleTtl,
    clientIdMetadataDocumentEnabled: cfg.oauth.mode === 'cimd',
    onError: ({ status, code }) => {
      log.warn('oauth_error', { status, code });
    },
  };
}

export function buildProvider(
  deps: AppDeps,
  mcpApi: ExportedHandlerWithFetch<Env>,
  defaultHandler: ExportedHandler<Env>,
): OAuthProvider<Env> {
  return new OAuthProvider<Env>(providerOptions(deps, mcpApi, defaultHandler));
}

/** Handler placeholder for helper-only provider instances (token guard, owner actions, maintenance). */
const INERT_HANDLER: ExportedHandlerWithFetch<Env> = {
  fetch: async () => textResponse(404, 'Not found'),
};

/** `getOAuthApi(providerOptions(...), env)`: helpers bound to the current config and the given KV env. */
export function oauthHelpers(deps: AppDeps, env: Env = deps.env): OAuthHelpers {
  return getOAuthApi<Env>(providerOptions(deps, INERT_HANDLER, INERT_HANDLER), env);
}

/** Every grant of the owner (paginated listing). */
export async function listOwnerGrantIds(api: OAuthHelpers): Promise<string[]> {
  const ids: string[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < 100; page++) {
    const res = await api.listUserGrants(OWNER_USER_ID, cursor === undefined ? { limit: 1000 } : { limit: 1000, cursor });
    for (const g of res.items) ids.push(g.id);
    if (res.cursor === undefined) break;
    cursor = res.cursor;
  }
  return ids;
}

/** Revokes every grant of the owner (and with it every access and refresh token). Returns how many. */
export async function revokeAllOwnerGrants(api: OAuthHelpers): Promise<number> {
  const ids = await listOwnerGrantIds(api);
  for (const id of ids) await api.revokeGrant(id, OWNER_USER_ID);
  return ids.length;
}
