// OAuth provider wiring (DESIGN Appendix A, U-8; SEC-2, SEC-3, SEC-12).
import { describe, expect, it } from 'vitest';
import { OWNER_USER_ID, SCOPE_MCP, oauthHelpers, providerOptions } from '../../../src/auth/provider';
import { createTestDeps } from '../../fakes/test-deps';
import {
  CLAUDE_CALLBACK, ORIGIN, RESOURCE, approveFlow, authorizeUrl, basicAuth, callMcp, connectedOwner, exchangeCode, grantIdOf, harness,
  issueTokens, openConsent, ownerAction, pkce, refreshTokens, tokenRequest, type Tokens,
} from './helpers';

async function getJson(h: ReturnType<typeof harness>, path: string, headers: Record<string, string> = {}): Promise<{ status: number; body: Record<string, unknown> | null; res: Response }> {
  const res = await h.send(new Request(ORIGIN + path, { headers }));
  const text = await res.text();
  return { status: res.status, body: text.length > 0 && res.headers.get('Content-Type')?.includes('json') ? JSON.parse(text) as Record<string, unknown> : null, res };
}

describe('providerOptions', () => {
  it('pins the documented configuration', () => {
    const t = createTestDeps();
    const api = { fetch: async () => new Response('api') };
    const def = { fetch: async () => new Response('default') };
    const o = providerOptions(t.deps, api, def);
    expect(o.apiRoute).toBe('/mcp');
    expect(o.apiHandler).toBe(api);
    expect(o.defaultHandler).toBe(def);
    expect(o.authorizeEndpoint).toBe(`${ORIGIN}/authorize`);
    expect(o.tokenEndpoint).toBe(`${ORIGIN}/token`);
    expect(o.clientRegistrationEndpoint).toBeUndefined();
    expect(o.scopesSupported).toEqual(['mcp', 'offline_access']);
    expect(o.requiredScopes).toEqual([SCOPE_MCP]);
    expect(o.resourceMetadata).toEqual({ resource: RESOURCE, authorization_servers: [ORIGIN] });
    expect([o.accessTokenTTL, o.refreshTokenTTL, o.refreshTokenIdleTTL]).toEqual([900, 2_592_000, 1_209_600]);
    expect(o.clientIdMetadataDocumentEnabled).toBe(false);
    expect(o.allowTokenExchangeGrant).toBeUndefined();
    expect(providerOptions(createTestDeps({ env: { OAUTH_CLIENT_MODE: 'cimd' } }).deps, api, def).clientIdMetadataDocumentEnabled).toBe(true);
    expect(OWNER_USER_ID).toBe('owner');
  });
  it('onError logs only status and code', () => {
    const t = createTestDeps();
    const o = providerOptions(t.deps, { fetch: async () => new Response() }, { fetch: async () => new Response() });
    o.onError?.({ code: 'invalid_client', description: 'secret-ish description owner@icloud.com', status: 401, headers: {}, internal: { category: 'c', reason: 'r', detail: 'd' } });
    expect(t.logs).toHaveLength(1);
    expect(t.records()[0]).toEqual({ level: 'warn', event: 'oauth_error', status: 401, code: 'invalid_client' });
  });
});

describe('metadata (U-8: the provider’s real output)', () => {
  it('authorization server metadata, own mode: S256, no registration endpoint, no CIMD flag', async () => {
    const h = harness();
    const { status, body, res } = await getJson(h, '/.well-known/oauth-authorization-server', { Origin: 'https://claude.ai' });
    expect(status).toBe(200);
    expect(body).toMatchObject({
      issuer: ORIGIN,
      authorization_endpoint: `${ORIGIN}/authorize`,
      token_endpoint: `${ORIGIN}/token`,
      revocation_endpoint: `${ORIGIN}/token`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      scopes_supported: ['mcp', 'offline_access'],
      authorization_response_iss_parameter_supported: true,
      protected_resources: [RESOURCE],
    });
    expect(body).not.toHaveProperty('registration_endpoint');
    expect(body).not.toHaveProperty('client_id_metadata_document_supported');
    expect(body?.token_endpoint_auth_methods_supported).toEqual(['client_secret_basic', 'client_secret_post', 'none']);
    expect([...res.headers.keys()].some((k) => k.startsWith('access-control-'))).toBe(false);
    expect(res.headers.get('Cache-Control')).toBe('no-store');
  });
  it('authorization server metadata, cimd mode: CIMD advertised', async () => {
    const h = harness({ env: { OAUTH_CLIENT_MODE: 'cimd' } });
    const { body } = await getJson(h, '/.well-known/oauth-authorization-server');
    expect(body?.client_id_metadata_document_supported).toBe(true);
    expect(body?.token_endpoint_auth_methods_supported).toContain('private_key_jwt');
    expect(body).not.toHaveProperty('registration_endpoint');
    expect(body?.code_challenge_methods_supported).toEqual(['S256']);
  });
  it('protected resource metadata lives at /.well-known/oauth-protected-resource/mcp only', async () => {
    const h = harness();
    const prm = await getJson(h, '/.well-known/oauth-protected-resource/mcp');
    expect(prm.status).toBe(200);
    expect(prm.body).toEqual({ resource: RESOURCE, authorization_servers: [ORIGIN], scopes_supported: ['mcp'], bearer_methods_supported: ['header'] });
    // RFC 9728 §3.3: no alias at the bare path (the provider answers 404 there).
    expect((await getJson(h, '/.well-known/oauth-protected-resource')).status).toBe(404);
    expect((await getJson(h, '/.well-known/oauth-protected-resource/other')).status).toBe(404);
    expect((await getJson(h, '/.well-known/oauth-authorization-server/mcp')).status).toBe(404);
  });
  it('HEAD on metadata carries no body', async () => {
    const h = harness();
    const res = await h.send(new Request(`${ORIGIN}/.well-known/oauth-authorization-server`, { method: 'HEAD' }));
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('');
  });
});

describe('SEC-3: dynamic client registration is off', () => {
  it('POST /register and friends are 404', async () => {
    const h = harness();
    for (const path of ['/register', '/oauth/register', '/token/register']) {
      const res = await h.send(new Request(ORIGIN + path, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ redirect_uris: [CLAUDE_CALLBACK], client_name: 'x' }),
      }));
      expect(res.status).toBe(404);
    }
  });
});

describe('SEC-12: lifetimes, rotation and client authentication', () => {
  it('issues 900 s access tokens and rotating refresh tokens; the old one dies once the new one is used', async () => {
    const h = harness();
    const { owner, tokens } = await issueTokens(h);
    expect(tokens.expires_in).toBe(900);
    const grants = await oauthHelpers(h.deps).listUserGrants('owner');
    const grant = grants.items.find((g) => g.id === grantIdOf(tokens.access_token));
    expect(grant).toBeDefined();
    const nowSec = Math.floor(Date.now() / 1000);
    expect(Math.abs((grant?.expiresAt ?? 0) - (nowSec + 2_592_000))).toBeLessThan(120);

    const r1 = await refreshTokens(h, owner.client, tokens.refresh_token);
    expect(r1.status).toBe(200);
    const t1 = (await r1.json()) as Tokens;
    // The idle TTL slides the grant to 14 days from this refresh.
    const after = (await oauthHelpers(h.deps).listUserGrants('owner')).items.find((g) => g.id === grantIdOf(tokens.access_token));
    expect(Math.abs((after?.expiresAt ?? 0) - (nowSec + 1_209_600))).toBeLessThan(120);
    // The previous refresh token stays valid until the new one is used...
    const retry = await refreshTokens(h, owner.client, tokens.refresh_token);
    expect(retry.status).toBe(200);
    const t2 = (await retry.json()) as Tokens;
    // ...using the newest one retires the older ones.
    expect((await refreshTokens(h, owner.client, t2.refresh_token)).status).toBe(200);
    const dead = await refreshTokens(h, owner.client, tokens.refresh_token);
    expect(dead.status).toBe(400);
    expect(await dead.json()).toMatchObject({ error: 'invalid_grant' });
    expect((await refreshTokens(h, owner.client, t1.refresh_token)).status).toBe(400);
  });
  it('a refresh token of a revoked grant is invalid_grant', async () => {
    const h = harness();
    const { owner, tokens } = await issueTokens(h);
    await oauthHelpers(h.deps).revokeGrant(grantIdOf(tokens.refresh_token), 'owner');
    const res = await refreshTokens(h, owner.client, tokens.refresh_token);
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: 'invalid_grant' });
    expect((await callMcp(h, tokens.access_token)).status).toBe(401);
  });
  it('accepts the secret by Basic and by form post, and rejects a wrong or missing secret with 401 invalid_client', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    // Wrong secret (Basic): the code is not burnt by a client-authentication failure.
    const a = await approveFlow(owner);
    const wrong = await tokenRequest(h, { grant_type: 'authorization_code', code: a.code, code_verifier: a.verifier, redirect_uri: CLAUDE_CALLBACK },
      { basic: { clientId: owner.client.clientId, clientSecret: 'x'.repeat(32) } });
    expect(wrong.status).toBe(401);
    expect(await wrong.json()).toMatchObject({ error: 'invalid_client' });
    expect(wrong.headers.get('WWW-Authenticate')).toContain('Basic');
    // Missing secret (form client_id only).
    const missing = await tokenRequest(h, { grant_type: 'authorization_code', code: a.code, code_verifier: a.verifier, client_id: owner.client.clientId });
    expect(missing.status).toBe(401);
    expect(await missing.json()).toMatchObject({ error: 'invalid_client' });
    // Form post works.
    const post = await tokenRequest(h, {
      grant_type: 'authorization_code', code: a.code, code_verifier: a.verifier, redirect_uri: CLAUDE_CALLBACK,
      client_id: owner.client.clientId, client_secret: owner.client.clientSecret,
    });
    expect(post.status).toBe(200);
    // Basic works (fresh code; the arming was consumed above, so arm again).
    expect((await ownerAction(owner.browser, 'connect-arm')).status).toBe(303);
    const b = await approveFlow(owner);
    expect((await exchangeCode(h, owner.client, b)).status).toBe(200);
  });
});

describe('SEC-2: audience binding', () => {
  it('binds tokens to cfg.resource and rejects another resource at /token with invalid_target', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const a = await approveFlow(owner);
    for (const resource of ['https://bridge.test/other', 'https://evil.test/mcp', 'https://bridge.test/mcp/']) {
      const res = await exchangeCode(h, owner.client, a, { resource });
      expect(res.status).toBe(400);
      expect(await res.json()).toMatchObject({ error: 'invalid_target' });
    }
    const ok = await exchangeCode(h, owner.client, a);
    expect(ok.status).toBe(200);
    const tokens = (await ok.json()) as Tokens;
    expect(tokens.resource).toBe(RESOURCE);
    const summary = await oauthHelpers(h.deps).unwrapToken(tokens.access_token);
    expect(summary?.audience).toBe(RESOURCE);
  });
  it('/authorize renders a local error for a non-canonical resource', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const { challenge } = await pkce();
    for (const resource of ['https://bridge.test/mcp?x=1', 'https://BRIDGE.TEST/mcp', 'https://bridge.test/mcp/', 'https://bridge.test', 'https://evil.test/mcp']) {
      const page = await openConsent(owner.browser, authorizeUrl({ clientId: owner.client.clientId, challenge, resource }));
      expect(page.status).toBe(400);
      expect(page.res.headers.get('Location')).toBeNull();
      expect(page.handle).toBe('');
    }
    const two = await openConsent(owner.browser, authorizeUrl({ clientId: owner.client.clientId, challenge, extra: [['resource', RESOURCE]] }));
    expect(two.status).toBe(400);
  });
});

describe('basic helpers', () => {
  it('Basic credentials are form-urlencoded inside base64 (the provider decodes them this way)', () => {
    expect(basicAuth('a b', 's:t')).toBe(`Basic ${btoa('a%20b:s%3At')}`);
  });
});
