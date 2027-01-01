// Edge guard (DESIGN §3.1): host pin, OPTIONS, /mcp/ subpaths, Origin policy, IP allowlist, rate limits, kill
// switches — in that order (SEC-13, SEC-14, SEC-34, SEC-35).
import { describe, expect, it } from 'vitest';
import {
  edgeGuard, hasMediaType, isProviderRoute, isSameOrigin, issuedBearer, readBodyLimited, readJsonObject,
} from '../../../src/auth/edge';
import { ipKey } from '../../../src/auth/ip';
import type { RequestScope } from '../../../src/core/context';
import { createTestDeps, fakeRateLimit, type TestDeps } from '../../fakes/test-deps';
import { ANTHROPIC_IP, Browser, ORIGIN, STRANGER_IP, callMcp, grantIdOf, harness, issueTokens, tokenRequest } from './helpers';

function scopeFor(ip: string | null): RequestScope {
  return { correlationId: 'cid-edge-0001', startedAt: Date.now(), clientIp: ip };
}

function req(path: string, init: RequestInit & { origin?: string; base?: string } = {}): Request {
  const headers = new Headers(init.headers);
  if (init.origin !== undefined) headers.set('Origin', init.origin);
  return new Request((init.base ?? ORIGIN) + path, { ...init, headers });
}

function countingLimiter(success = true): RateLimit & { keys: string[] } {
  const keys: string[] = [];
  return { keys, limit: async ({ key }: { key: string }) => { keys.push(key); return { success }; } } as unknown as RateLimit & { keys: string[] };
}

async function guard(t: TestDeps, r: Request, ip: string | null = ANTHROPIC_IP): Promise<{ res: Response | null; scope: RequestScope }> {
  const scope = scopeFor(ip);
  return { res: await edgeGuard(r, t.deps, scope), scope };
}

describe('step 1: host pin', () => {
  it.each([
    'https://evil.test/mcp', 'https://bridge.test:8443/mcp', 'http://bridge.test/mcp', 'https://bridge.test./owner',
    'https://sub.bridge.test/token', 'https://bridge.test.evil.test/authorize',
  ])('404 for %s', async (url) => {
    const t = createTestDeps();
    const { res } = await guard(t, new Request(url));
    expect(res?.status).toBe(404);
    expect(await res?.text()).toBe('Not found');
    expect(t.state.calls).toHaveLength(0);
  });
  it('accepts the configured host (case-insensitively, as URLs are)', async () => {
    const t = createTestDeps();
    expect((await guard(t, new Request('https://BRIDGE.test/.well-known/oauth-authorization-server'))).res).toBeNull();
  });
});

describe('step 2: OPTIONS', () => {
  it.each(['/mcp', '/token', '/authorize', '/authorize/decision', '/owner', '/setup', '/.well-known/oauth-authorization-server', '/nope'])(
    '405 with Allow: GET, POST on %s', async (path) => {
      const t = createTestDeps();
      const { res } = await guard(t, req(path, { method: 'OPTIONS', origin: 'https://claude.ai', headers: { 'Access-Control-Request-Method': 'POST' } }));
      expect(res?.status).toBe(405);
      expect(res?.headers.get('Allow')).toBe('GET, POST');
      expect([...(res?.headers.keys() ?? [])].some((k) => k.startsWith('access-control-'))).toBe(false);
    },
  );
  it('comes after the host pin', async () => {
    const t = createTestDeps();
    expect((await guard(t, new Request('https://evil.test/mcp', { method: 'OPTIONS' }))).res?.status).toBe(404);
  });
});

describe('step 3: /mcp/<anything>', () => {
  it.each(['/mcp/', '/mcp/x', '/mcp/x/y', '/mcp//', '/mcp/%2fx'])('404 for %s, before the Origin check', async (path) => {
    const t = createTestDeps();
    const { res } = await guard(t, req(path, { method: 'POST', origin: 'https://evil.test' }));
    expect(res?.status).toBe(404);
  });
});

describe('step 4: Origin policy on provider routes', () => {
  const providerPaths = ['/mcp', '/token', '/.well-known/oauth-authorization-server', '/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'];
  it.each(providerPaths)('403 for a foreign Origin on %s (logged as auth_reject)', async (path) => {
    const t = createTestDeps();
    for (const origin of ['https://evil.test', 'null', 'https://claude.ai.evil.test', 'http://claude.ai', 'https://bridge.test:444']) {
      const { res } = await guard(t, req(path, { method: 'POST', origin }));
      expect(res?.status).toBe(403);
    }
    expect(t.records().filter((r) => r.event === 'auth_reject' && r.reason === 'origin')).toHaveLength(5);
  });
  it.each(providerPaths)('lets no Origin, our origin and Claude origins through on %s', async (path) => {
    const t = createTestDeps();
    for (const origin of [undefined, ORIGIN, 'https://claude.ai', 'https://claude.com']) {
      const { res } = await guard(t, req(path, origin === undefined ? {} : { origin }));
      expect(res).toBeNull();
    }
  });
  it('does not apply to browser routes (their own endpoints check Origin)', async () => {
    const t = createTestDeps();
    expect((await guard(t, req('/owner/login', { origin: 'https://evil.test' }))).res).toBeNull();
    expect(isProviderRoute('/authorize')).toBe(false);
    expect(isProviderRoute('/.well-known/oauth-protected-resource/other')).toBe(true);
  });
  it('comes before the IP check', async () => {
    const t = createTestDeps();
    const { res } = await guard(t, req('/mcp', { method: 'POST', origin: 'https://evil.test' }), STRANGER_IP);
    expect(res?.status).toBe(403);
    expect(t.records().some((r) => r.event === 'ip_reject')).toBe(false);
  });
});

describe('step 5: IP allowlist (SEC-13)', () => {
  it('denies /mcp and /token from outside the ranges, and missing or unparseable addresses', async () => {
    const t = createTestDeps();
    for (const path of ['/mcp', '/token']) {
      for (const ip of [STRANGER_IP, null, 'garbage', '2001:db8::1', '160.79.112.0']) {
        const { res } = await guard(t, req(path, { method: 'POST' }), ip);
        expect(res?.status).toBe(403);
      }
    }
    expect(t.records().filter((r) => r.event === 'ip_reject')).toHaveLength(10);
    expect(t.state.calls).toHaveLength(0);
  });
  it('allows the Anthropic ranges (and IPv4-mapped forms)', async () => {
    const t = createTestDeps();
    for (const ip of ['160.79.104.10', '153.61.208.200', '::ffff:160.79.104.10']) {
      expect((await guard(t, req('/mcp', { method: 'POST' }), ip)).res).toBeNull();
    }
  });
  it('is never applied to /authorize, /setup, /owner or metadata', async () => {
    const t = createTestDeps();
    for (const path of ['/authorize', '/authorize/decision', '/setup', '/setup/options', '/owner', '/owner/login', '/owner/action',
      '/.well-known/oauth-authorization-server', '/.well-known/oauth-protected-resource/mcp']) {
      expect((await guard(t, req(path), STRANGER_IP)).res).toBeNull();
      expect((await guard(t, req(path), null)).res).toBeNull();
    }
  });
  it('honours IP_ALLOWLIST_EXTRA ranges', async () => {
    const t = createTestDeps({ env: { IP_ALLOWLIST_EXTRA: '2001:db8::/32, 198.51.100.0/24' } });
    expect((await guard(t, req('/mcp', { method: 'POST' }), '2001:db8:1::5')).res).toBeNull();
    expect((await guard(t, req('/token', { method: 'POST' }), '198.51.100.77')).res).toBeNull();
    expect((await guard(t, req('/mcp', { method: 'POST' }), '2001:db9::1')).res?.status).toBe(403);
    expect((await guard(t, req('/mcp', { method: 'POST' }), ANTHROPIC_IP)).res).toBeNull();
  });
  it('is off only with IP_ALLOWLIST_MODE=off', async () => {
    const off = createTestDeps({ env: { IP_ALLOWLIST_MODE: 'off' } });
    expect((await guard(off, req('/mcp', { method: 'POST' }), STRANGER_IP)).res).toBeNull();
    expect((await guard(off, req('/token', { method: 'POST' }), null)).res).toBeNull();
    const typo = createTestDeps({ env: { IP_ALLOWLIST_MODE: 'OFF' } });
    expect((await guard(typo, req('/mcp', { method: 'POST' }), STRANGER_IP)).res?.status).toBe(403);
  });
});

describe('step 6: rate limits (SEC-34)', () => {
  // Review R-1: the edge no longer charges one global 'mcp' key before authentication (which any token-less caller
  // behind Anthropic's shared egress could exhaust for the owner). Token-less /mcp traffic is charged per address
  // group under 'anon:<ipKey>'; a request carrying a token of the issued shape is charged only after the provider
  // validated it, to its grant (front.ts; see "the owner's /mcp budget" below).
  it('charges token-less /mcp to RL_MCP per address group ("anon:" + ipKey), never /mcp with an issued-shape token, and RL_AUTH per ipKey elsewhere', async () => {
    const mcp = countingLimiter();
    const auth = countingLimiter();
    const t = createTestDeps({ env: { RL_MCP: mcp, RL_AUTH: auth } });
    const bearer = `Bearer owner:${'A'.repeat(16)}:${'B'.repeat(32)}`;
    await guard(t, req('/mcp', { method: 'POST' }));
    await guard(t, req('/mcp', { method: 'POST', headers: { Authorization: 'Bearer not-ours' } }), '160.79.104.200');
    await guard(t, req('/mcp', { method: 'POST', headers: { Authorization: bearer } }));
    await guard(t, req('/mcp', { method: 'POST', headers: { Authorization: bearer.replace('Bearer', 'bearer\t') } }));
    await guard(t, req('/token', { method: 'POST' }));
    await guard(t, req('/owner/login'), '198.51.100.7');
    await guard(t, req('/no-such-route'), null);
    expect(mcp.keys).toEqual([`anon:${await ipKey(ANTHROPIC_IP)}`, `anon:${await ipKey('160.79.104.200')}`]);
    expect(auth.keys).toEqual([await ipKey(ANTHROPIC_IP), await ipKey('198.51.100.7'), 'none']);
  });
  it('issuedBearer recognises exactly the provider’s Bearer syntax and token shape', () => {
    const tok = `owner:${'A'.repeat(16)}:${'B'.repeat(32)}`;
    const with_ = (h: string): Request => req('/mcp', { method: 'POST', headers: { Authorization: h } });
    expect(issuedBearer(with_(`Bearer ${tok}`))).toBe(tok);
    expect(issuedBearer(with_(`BEARER \t${tok}`))).toBe(tok);
    for (const h of [`Bearer  ${tok} x`, `Bearer ${tok},x`, `Basic ${tok}`, `Bearer user:${'A'.repeat(16)}:${'B'.repeat(32)}`,
      `Bearer owner:${'A'.repeat(15)}:${'B'.repeat(32)}`, `Bearer owner:${'A'.repeat(16)}:${'B'.repeat(33)}`, 'Bearer', '']) {
      expect(issuedBearer(with_(h)), h).toBeNull();
    }
    expect(issuedBearer(req('/mcp'))).toBeNull();
  });
  it('answers 429 with Retry-After: 60 before touching the Durable Object', async () => {
    const t = createTestDeps({ env: { RL_MCP: fakeRateLimit(false), RL_AUTH: fakeRateLimit(false) } });
    t.state.killSwitch = true;
    for (const path of ['/mcp', '/authorize', '/owner']) {
      const { res } = await guard(t, req(path, { method: 'POST' }));
      expect(res?.status).toBe(429);
      expect(res?.headers.get('Retry-After')).toBe('60');
      expect(await res?.json()).toEqual({ error: 'rate_limited' });
    }
    expect(t.state.calls).toHaveLength(0);
  });
  it('a POST /token over its address budget goes on to the token guard with the 429 in hand (own mode); any other is answered', async () => {
    const t = createTestDeps({ env: { RL_AUTH: fakeRateLimit(false) } });
    const own = await guard(t, req('/token', { method: 'POST' }));
    expect(own.res).toBeNull();
    expect(own.scope.tokenLimited?.status).toBe(429);
    expect((await guard(t, req('/token'))).res?.status).toBe(429);
    const cimd = createTestDeps({ env: { OAUTH_CLIENT_MODE: 'cimd', RL_AUTH: fakeRateLimit(false) } });
    expect((await guard(cimd, req('/token', { method: 'POST' }))).res?.status).toBe(429);
  });
  it('allows the request when a binding is missing or failing', async () => {
    const missing = createTestDeps({ env: { RL_MCP: undefined, RL_AUTH: undefined } });
    expect(missing.cfg.problems).toContain('ratelimit_binding_missing');
    expect((await guard(missing, req('/mcp', { method: 'POST' }))).res).toBeNull();
    const failing = { limit: async () => { throw new Error('boom'); } } as unknown as RateLimit;
    const t = createTestDeps({ env: { RL_AUTH: failing } });
    expect((await guard(t, req('/owner/login'))).res).toBeNull();
    expect(t.records().some((r) => r.event === 'rate_limited' && r.reason === 'binding_error')).toBe(true);
  });
  it('does not rate-limit rejected OPTIONS or /mcp/ requests', async () => {
    const mcp = countingLimiter(false);
    const auth = countingLimiter(false);
    const t = createTestDeps({ env: { RL_MCP: mcp, RL_AUTH: auth } });
    expect((await guard(t, req('/mcp', { method: 'OPTIONS' }))).res?.status).toBe(405);
    expect((await guard(t, req('/mcp/x'))).res?.status).toBe(404);
    expect(mcp.keys.length + auth.keys.length).toBe(0);
  });
});

describe('step 7: kill switches and control state (SEC-14)', () => {
  it('soft kill switch: /mcp and /token answer 503 temporarily_unavailable; browser routes continue', async () => {
    const t = createTestDeps();
    t.state.killSwitch = true;
    for (const path of ['/mcp', '/token']) {
      const { res } = await guard(t, req(path, { method: 'POST' }));
      expect(res?.status).toBe(503);
      expect(await res?.json()).toEqual({ error: 'temporarily_unavailable' });
    }
    for (const path of ['/owner', '/owner/login', '/authorize', '/setup', '/.well-known/oauth-authorization-server']) {
      expect((await guard(t, req(path))).res).toBeNull();
    }
    expect(t.records().filter((r) => r.event === 'kill_switch' && r.reason === 'soft')).toHaveLength(2);
  });
  it('hard kill (BRIDGE_DISABLED) answers 503 without needing the Durable Object', async () => {
    const t = createTestDeps({ env: { BRIDGE_DISABLED: 'true' } });
    t.state.failNext('getControl', 10);
    for (const path of ['/mcp', '/token']) {
      const { res } = await guard(t, req(path, { method: 'POST' }));
      expect(res?.status).toBe(503);
    }
    expect(t.state.callCount('getControl')).toBe(0);
    expect(t.records().filter((r) => r.event === 'kill_switch' && r.reason === 'env')).toHaveLength(2);
  });
  it('stores the control state in scope.control for /mcp, /token, /authorize* and /owner*, not for others', async () => {
    const t = createTestDeps();
    await t.state.setOAuthClientId('client-x');
    for (const path of ['/mcp', '/token', '/authorize', '/authorize/decision', '/owner', '/owner/action']) {
      const { scope } = await guard(t, req(path, { method: 'POST' }));
      expect(scope.control?.oauthClientId).toBe('client-x');
    }
    for (const path of ['/setup', '/.well-known/oauth-authorization-server', '/unknown']) {
      const { scope } = await guard(t, req(path));
      expect(scope.control).toBeUndefined();
    }
  });
  it('fails closed when the Durable Object fails on /mcp', async () => {
    const t = createTestDeps();
    t.state.failNext('getControl');
    await expect(guard(t, req('/mcp', { method: 'POST' }))).rejects.toThrow();
  });
});

describe('the owner’s /mcp budget (review R-1)', () => {
  /** A limiter with the binding's semantics: `limit` calls per key (one period). */
  function limiter(limit: number): RateLimit & { counts: Map<string, number> } {
    const counts = new Map<string, number>();
    return {
      counts,
      limit: async ({ key }: { key: string }) => {
        const n = (counts.get(key) ?? 0) + 1;
        counts.set(key, n);
        return { success: n <= limit };
      },
    } as unknown as RateLimit & { counts: Map<string, number> };
  }

  it('is charged per grant only after the token is validated; token-less and forged-token floods never touch it', async () => {
    const rl = limiter(3);
    const h = harness({ env: { RL_MCP: rl } });
    const { tokens } = await issueTokens(h);
    const grant = `grant:${grantIdOf(tokens.access_token)}`;
    // Strangers behind the same shared egress address as the owner's Claude: token-less and forged tokens.
    for (let i = 0; i < 5; i++) {
      expect((await callMcp(h, null)).status).toBe(i < 3 ? 401 : 429);
      expect((await callMcp(h, `owner:${grantIdOf(tokens.access_token)}:${'x'.repeat(32)}`)).status).toBe(401);
    }
    expect(rl.counts.get(grant)).toBeUndefined();
    // The owner's valid token: three calls per period, then 429 with Retry-After.
    for (let i = 0; i < 3; i++) expect((await callMcp(h, tokens.access_token)).status).toBe(200);
    const limited = await callMcp(h, tokens.access_token);
    expect(limited.status).toBe(429);
    expect(limited.headers.get('Retry-After')).toBe('60');
    expect(await limited.json()).toEqual({ error: 'rate_limited' });
    expect(rl.counts.get(grant)).toBe(4);
    expect(h.mcpCalls).toHaveLength(3);
    expect(h.records().some((r) => r.event === 'rate_limited' && r.reason === 'grant')).toBe(true);
  });
  it('a missing or failing RL_MCP binding never blocks the owner (as everywhere else)', async () => {
    const failing = { limit: async () => { throw new Error('boom'); } } as unknown as RateLimit;
    for (const RL_MCP of [undefined, failing]) {
      const h = harness({ env: { RL_MCP } });
      const { tokens } = await issueTokens(h);
      expect((await callMcp(h, tokens.access_token)).status).toBe(200);
    }
  });
});

describe('through the front', () => {
  it('kill switch on: /mcp and /token 503, owner pages still work; off again restores', async () => {
    const h = harness();
    h.state.killSwitch = true;
    expect((await callMcp(h, null)).status).toBe(503);
    expect((await tokenRequest(h, { grant_type: 'refresh_token', refresh_token: 'x' })).status).toBe(503);
    expect((await new Browser(h).get('/owner/login')).status).toBe(200);
    h.state.killSwitch = false;
    expect((await callMcp(h, null)).status).toBe(401);
  });
  it('IP allowlist through the front: a stranger gets 403 on /mcp but the login page', async () => {
    const h = harness();
    expect((await callMcp(h, null, { ip: STRANGER_IP })).status).toBe(403);
    expect((await new Browser(h, STRANGER_IP).get('/owner/login')).status).toBe(200);
  });
});

describe('request helpers', () => {
  it('isSameOrigin requires an exact Origin header', () => {
    const cfg = { origin: ORIGIN };
    expect(isSameOrigin(req('/x', { origin: ORIGIN }), cfg)).toBe(true);
    expect(isSameOrigin(req('/x'), cfg)).toBe(false);
    expect(isSameOrigin(req('/x', { origin: 'https://bridge.test.' }), cfg)).toBe(false);
    expect(isSameOrigin(req('/x', { origin: 'HTTPS://BRIDGE.TEST' }), cfg)).toBe(false);
  });
  it('hasMediaType ignores parameters and case', () => {
    expect(hasMediaType(req('/x', { method: 'POST', headers: { 'Content-Type': 'Application/JSON; charset=utf-8' } }), 'application/json')).toBe(true);
    expect(hasMediaType(req('/x', { method: 'POST', headers: { 'Content-Type': 'text/plain' } }), 'application/json')).toBe(false);
    expect(hasMediaType(req('/x', { method: 'POST', headers: { 'Content-Type': 'application/jsonx' } }), 'application/json')).toBe(false);
  });
  it('readBodyLimited enforces declared and actual sizes; readJsonObject accepts only objects', async () => {
    expect(await readBodyLimited(req('/x', { method: 'POST', body: 'x'.repeat(11) }), 10)).toBeNull();
    expect((await readBodyLimited(req('/x', { method: 'POST', body: 'x'.repeat(10) }), 10))?.byteLength).toBe(10);
    const stream = new ReadableStream<Uint8Array>({ start(c) { c.enqueue(new Uint8Array(8)); c.enqueue(new Uint8Array(8)); c.close(); } });
    expect(await readBodyLimited(new Request(`${ORIGIN}/x`, { method: 'POST', body: stream }), 10)).toBeNull();
    expect(await readJsonObject(req('/x', { method: 'POST', body: '[1]' }), 100)).toEqual({ ok: false, reason: 'invalid' });
    expect(await readJsonObject(req('/x', { method: 'POST', body: '{"a":1}' }), 100)).toEqual({ ok: true, value: { a: 1 } });
    expect(await readJsonObject(req('/x', { method: 'POST', body: new Uint8Array([0x7b, 0xff, 0x7d]) }), 100)).toEqual({ ok: false, reason: 'invalid' });
  });
});
