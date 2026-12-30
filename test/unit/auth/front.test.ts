// The auth front end to end (SEC-1, SEC-32/35 through the front, path variants, the full OAuth flow, canary).
import { env as workerEnv } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import type { Env } from '../../../src/core/env';
import { TEST_PASSWORD } from '../../fakes/test-deps';
import {
  ANTHROPIC_IP, Browser, CLAUDE_CALLBACK, ORIGIN, RESOURCE, SETUP_TOKEN, approveFlow, callMcp, connectedOwner, exchangeCode,
  harness, issueTokens, refreshTokens, type Tokens,
} from './helpers';

describe('full OAuth flow (own mode)', () => {
  it('enrolls, creates the client, arms, consents with a passkey, exchanges the code and calls /mcp', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const approved = await approveFlow(owner, { state: 'xyz' });
    const redirect = new URL(approved.redirectTo);
    expect(`${redirect.origin}${redirect.pathname}`).toBe(CLAUDE_CALLBACK);
    expect(redirect.searchParams.get('state')).toBe('xyz');
    expect(redirect.searchParams.get('iss')).toBe(ORIGIN);
    expect(approved.code).toMatch(/^owner:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]{32}$/);

    const res = await exchangeCode(h, owner.client, approved);
    expect(res.status).toBe(200);
    const tokens = (await res.json()) as Tokens;
    expect(tokens.token_type).toBe('bearer');
    expect(tokens.expires_in).toBe(900);
    expect(tokens.scope).toBe('mcp');
    expect(tokens.resource).toBe(RESOURCE);
    expect(typeof tokens.refresh_token).toBe('string');

    const mcp = await callMcp(h, tokens.access_token);
    expect(mcp.status).toBe(200);
    expect(h.mcpCalls).toHaveLength(1);
    const call = h.mcpCalls[0]!;
    expect(call.props).toMatchObject({ v: 1 });
    expect(typeof (call.props as { grantedAt: unknown }).grantedAt).toBe('number');
    expect(call.auth).toMatchObject({ audience: RESOURCE, scope: ['mcp'], userId: 'owner', clientId: owner.client.clientId });

    // Refresh rotates and needs no arming.
    const r2 = await refreshTokens(h, owner.client, tokens.refresh_token);
    expect(r2.status).toBe(200);
    const t2 = (await r2.json()) as Tokens;
    expect(t2.refresh_token).not.toBe(tokens.refresh_token);
    expect((await callMcp(h, t2.access_token)).status).toBe(200);
  });
});

describe('path variants and the 404 contract (SEC-35)', () => {
  it.each([
    ['POST', '/MCP'], ['POST', '/Mcp'], ['POST', '/mcp/'], ['POST', '/mcp/x'], ['POST', '/mcp/tools/list'], ['POST', '/m%63p'],
    ['POST', '/mcp%2F'], ['POST', '/mcp%2fx'], ['POST', '//mcp'], ['POST', '/mcp;x'], ['POST', '/%2e%2e/mcp/x'],
    ['POST', '/TOKEN'], ['POST', '/token/'], ['POST', '/tok%65n'], ['GET', '/Owner'], ['GET', '/owner/'], ['GET', '/OWNER/login'],
    ['GET', '/authorize/'], ['GET', '/Authorize'], ['GET', '/setup/'], ['GET', '/.well-known/oauth-authorization-server/'],
    ['POST', '/'], ['POST', '/favicon.ico'], ['GET', '/favicon.png'], ['GET', '/health'], ['POST', '/register'], ['GET', '/.well-known/openid-configuration'],
  ])('%s %s → 404 text/plain "Not found", never the MCP handler', async (method, path) => {
    const h = harness();
    const res = await h.send(new Request(ORIGIN + path, { method, headers: { Authorization: 'Bearer x', 'Content-Type': 'application/json' }, ...(method === 'POST' ? { body: '{}' } : {}) }));
    expect(res.status).toBe(404);
    expect(res.headers.get('Content-Type')).toBe('text/plain; charset=utf-8');
    expect(await res.text()).toBe('Not found');
    expect(h.mcpCalls).toHaveLength(0);
  });
  it('GET / is the public index page and the icon paths serve the icon in each format', async () => {
    const h = harness();
    const home = await h.send(new Request(`${ORIGIN}/`));
    expect(home.status).toBe(200);
    expect(home.headers.get('Content-Type')).toBe('text/html; charset=utf-8');
    const html = await home.text();
    for (const href of ['/favicon.ico', '/favicon.svg', '/icon-192.png', '/apple-touch-icon.png']) expect(html).toContain(`href="${href}"`);
    const svg = await h.send(new Request(`${ORIGIN}/favicon.svg`));
    expect(svg.status).toBe(200);
    expect(svg.headers.get('Content-Type')).toBe('image/svg+xml');
    expect(await svg.text()).toMatch(/^<svg /);
    // Magic bytes: ICO is 00 00 01 00, PNG is 89 'P' 'N' 'G'.
    for (const [path, type, magic] of [
      ['/favicon.ico', 'image/x-icon', [0x00, 0x00, 0x01, 0x00]],
      ['/icon-192.png', 'image/png', [0x89, 0x50, 0x4e, 0x47]],
      ['/apple-touch-icon.png', 'image/png', [0x89, 0x50, 0x4e, 0x47]],
    ] as const) {
      const res = await h.send(new Request(ORIGIN + path));
      expect(res.status, path).toBe(200);
      expect(res.headers.get('Content-Type'), path).toBe(type);
      expect([...new Uint8Array(await res.arrayBuffer()).slice(0, 4)], path).toEqual(magic);
    }
    expect(h.mcpCalls).toHaveLength(0);
  });
  it('dot segments that resolve to /mcp are /mcp (URL normalisation happens before routing)', async () => {
    const h = harness();
    const res = await h.send(new Request(`${ORIGIN}/x/../mcp`, { method: 'POST', body: '{}' }));
    expect(res.status).toBe(401);
  });
});

describe('base headers through the front + withBaseHeaders (SEC-32)', () => {
  it('provider responses lose every Access-Control-* header and carry no-store', async () => {
    const h = harness();
    for (const [path, init] of [
      ['/.well-known/oauth-authorization-server', {}],
      ['/.well-known/oauth-protected-resource/mcp', {}],
      ['/mcp', { method: 'POST', body: '{}' }],
      ['/token', { method: 'POST', body: 'grant_type=refresh_token', headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }],
    ] as [string, RequestInit][]) {
      const headers = new Headers(init.headers);
      headers.set('Origin', 'https://claude.ai');
      const res = await h.send(new Request(ORIGIN + path, { ...init, headers }));
      expect([...res.headers.keys()].filter((k) => k.startsWith('access-control-'))).toEqual([]);
      expect(res.headers.get('Cache-Control')).toBe('no-store');
      expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
      expect(res.headers.get('Referrer-Policy')).toBe('no-referrer');
    }
  });
});

describe('front composition', () => {
  it('a spread copy of the real workerd env keeps every binding (perRequestEnv relies on it)', () => {
    const copy = { ...(workerEnv as Env), OAUTH_PROVIDER: undefined };
    expect(typeof copy.OAUTH_KV.get).toBe('function');
    expect(typeof copy.STATE.idFromName).toBe('function');
    expect(copy.PUBLIC_HOSTNAME).toBe('bridge.test');
    expect(Object.keys(workerEnv)).toEqual(expect.arrayContaining(['OAUTH_KV', 'STATE', 'PUBLIC_HOSTNAME', 'APPLE_APP_PASSWORD']));
  });
  it('never leaves provider helpers on the caller’s env (they would outlive their config)', async () => {
    const h = harness();
    await new Browser(h).get('/owner/login');
    await callMcp(h, null);
    expect(h.env.OAUTH_PROVIDER).toBeUndefined();
  });
  it('a Durable Object failure on /mcp fails closed (the exception reaches app.ts, which answers 500)', async () => {
    const h = harness();
    h.state.failNext('getControl');
    await expect(callMcp(h, null)).rejects.toThrow();
    expect(h.mcpCalls).toHaveLength(0);
  });
  it('the MCP handler runs with the control state in scope.control', async () => {
    const h = harness();
    const { tokens, owner } = await issueTokens(h);
    expect((await callMcp(h, tokens.access_token)).status).toBe(200);
    expect(h.lastScope?.control?.oauthClientId).toBe(owner.client.clientId);
  });
  it('GET /token is the provider’s 405; the token guard only sees POST', async () => {
    const h = harness();
    const res = await h.send(new Request(`${ORIGIN}/token`));
    expect(res.status).toBe(405);
    expect(h.state.callCount('claimOnce')).toBe(0);
  });
});

describe('canary (SEC-31)', () => {
  it('neither the Apple password nor the setup token nor any token appears in a response or log line', async () => {
    const h = harness();
    const { owner, tokens } = await issueTokens(h);
    await callMcp(h, tokens.access_token);
    await refreshTokens(h, owner.client, tokens.refresh_token);
    await callMcp(h, 'owner:AAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB');
    await new Browser(h, ANTHROPIC_IP).postJson('/setup/options', { setupToken: `${SETUP_TOKEN}-wrong` });
    const responses = h.seen.join('\n');
    const logs = h.logs.join('\n');
    expect(responses).not.toContain(TEST_PASSWORD);
    expect(logs).not.toContain(TEST_PASSWORD);
    expect(responses).not.toContain(SETUP_TOKEN);
    expect(logs).not.toContain(SETUP_TOKEN);
    for (const secret of [tokens.access_token, tokens.refresh_token, owner.client.clientSecret]) expect(logs).not.toContain(secret);
    // The client secret appears in exactly one response: the one that created the client.
    expect(h.seen.filter((r) => r.includes(owner.client.clientSecret))).toHaveLength(1);
    // Every log line is an allowlisted JSON record without IPs or addresses.
    for (const line of h.logs) {
      const rec = JSON.parse(line) as Record<string, unknown>;
      expect(typeof rec.event).toBe('string');
      expect(line).not.toMatch(/160\.79\.104\.10|198\.51\.100\.7|owner@icloud\.com/);
    }
  });
});

describe('grant epoch on /mcp (P-2)', () => {
  it('a valid token whose grant is older than grantsNotBefore is refused (401 invalid_token) before the MCP handler', async () => {
    const h = harness();
    const { tokens } = await issueTokens(h);
    expect((await callMcp(h, tokens.access_token)).status).toBe(200);
    await h.state.advanceGrantsNotBefore();
    const res = await callMcp(h, tokens.access_token);
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: 'invalid_token' });
    expect(res.headers.get('WWW-Authenticate'))
      .toBe(`Bearer realm="OAuth", resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/mcp", error="invalid_token", scope="mcp"`);
    expect(h.mcpCalls).toHaveLength(1);
    expect(h.records().some((r) => r.event === 'auth_reject' && r.reason === 'grant_stale')).toBe(true);
  });
  it('the grant stamp is issued by the Durable Object when the arming is taken, and recorded in the props', async () => {
    const h = harness();
    const { tokens } = await issueTokens(h);
    await callMcp(h, tokens.access_token);
    const stamp = (h.mcpCalls[0]?.props as { grantedAt?: unknown }).grantedAt;
    expect(stamp).toBe(h.state.grantClock);
    expect(stamp).toBeGreaterThanOrEqual(h.state.grantsNotBefore);
    // Enrollment advanced the epoch before this grant existed; the grant is newer, so it works.
    expect(h.state.grantsNotBefore).toBeGreaterThan(0);
  });
  it('uses the control state the edge guard loaded (no extra Durable Object call per request)', async () => {
    const h = harness();
    const { tokens } = await issueTokens(h);
    const before = h.state.callCount('getControl');
    expect((await callMcp(h, tokens.access_token)).status).toBe(200);
    expect(h.state.callCount('getControl')).toBe(before + 1);
  });
});

describe('SEC-1: unauthenticated /mcp', () => {
  it('answers 401 with the resource_metadata challenge and never reaches the MCP handler, services or iCloud', async () => {
    const h = harness();
    for (const method of ['POST', 'GET', 'DELETE']) {
      const res = await callMcp(h, null, { method });
      expect(res.status).toBe(401);
      const challenge = res.headers.get('WWW-Authenticate') ?? '';
      expect(challenge).toMatch(/^Bearer /);
      expect(challenge).toContain(`resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/mcp"`);
      expect(challenge).toContain('scope="mcp"');
    }
    const bad = await callMcp(h, 'owner:AAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB');
    expect(bad.status).toBe(401);
    expect(bad.headers.get('WWW-Authenticate')).toContain('error="invalid_token"');
    expect(h.mcpCalls).toHaveLength(0);
    expect(h.egressCalls).toHaveLength(0);
    // The only DO traffic is the edge guard's control read: no lease, quota, circuit or idempotency call.
    expect(new Set(h.state.calls.map((c) => c.method))).toEqual(new Set(['getControl']));
  });
});
