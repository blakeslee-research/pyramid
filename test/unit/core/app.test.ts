// Composition root (DESIGN §2.2, §5.1, SEC-14, SEC-32). Uses the app.ts test seams so it never depends on the stubs
// that other workstreams are replacing: the auth front is always faked here.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { env as runtimeEnv } from 'cloudflare:workers';
import { createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { __setFrontFactoryForTest, handleFetch, handleScheduled, makeDeps } from '../../../src/app';
import { parseConfig } from '../../../src/core/config';
import type { AppDeps, RequestScope } from '../../../src/core/context';
import type { Env } from '../../../src/core/env';
import { BridgeError } from '../../../src/core/errors';
import { __setEntriesForTest, requestEntries, type Entries } from '../../../src/gateway/tools';
import { captureLogger, TEST_PASSWORD, TEST_VARS, testScope, testServiceContext } from '../../fakes/test-deps';

type FrontFactory = Parameters<typeof __setFrontFactoryForTest>[0];

interface FrontCall { req: Request; deps: AppDeps; scope: RequestScope; hasMcpApi: boolean }

let calls: FrontCall[] = [];
let respond: (req: Request) => Response | Promise<Response> = () => new Response('front', { status: 200 });
let logLines: string[] = [];

const fakeFront: FrontFactory = (deps, mcpApi, scope) => ({
  fetch: async (req: Request) => {
    calls.push({ req, deps, scope, hasMcpApi: typeof mcpApi?.fetch === 'function' });
    return respond(req);
  },
});

/** The workerd bindings with the explicit test vars (never the vars shipped in wrangler.jsonc, which are placeholders). */
function envWith(over: Record<string, unknown> = {}): Env {
  const { OAUTH_KV, STATE, RL_MCP, RL_AUTH } = runtimeEnv as Env;
  return { OAUTH_KV, STATE, RL_MCP, RL_AUTH, ...TEST_VARS, ...over } as Env;
}

async function run(path: string, init: RequestInit = {}, over: Record<string, unknown> = {}): Promise<Response> {
  const ctx = createExecutionContext();
  const res = await handleFetch(new Request(`https://bridge.test${path}`, init), envWith(over), ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

function expectBase(res: Response): string {
  expect(res.headers.get('cache-control')).toBe('no-store');
  expect(res.headers.get('x-content-type-options')).toBe('nosniff');
  expect(res.headers.get('referrer-policy')).toBe('no-referrer');
  const cors: string[] = [];
  res.headers.forEach((_v, k) => { if (k.toLowerCase().startsWith('access-control-')) cors.push(k); });
  expect(cors).toEqual([]);
  const cid = res.headers.get('x-correlation-id');
  expect(cid).toMatch(/^[A-Za-z0-9_-]{12}$/);
  return cid!;
}

beforeEach(() => {
  calls = [];
  respond = () => new Response('front', { status: 200 });
  logLines = [];
  vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { logLines.push(a.map(String).join(' ')); });
  __setFrontFactoryForTest(fakeFront);
});

afterEach(() => {
  __setFrontFactoryForTest(null);
  __setEntriesForTest(null);
  vi.restoreAllMocks();
});

describe('test seams', () => {
  it('are active in Vitest test mode', () => {
    expect((import.meta as { env?: { MODE?: string } }).env?.MODE).toBe('test');
  });

  it('the front seam routes every non-killed request through the injected front with deps, an MCP handler and the scope', async () => {
    const res = await run('/owner', { headers: { 'CF-Connecting-IP': '203.0.113.9' } });
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('front');
    expect(calls).toHaveLength(1);
    const c = calls[0]!;
    expect(c.hasMcpApi).toBe(true);
    expect(c.scope.clientIp).toBe('203.0.113.9');
    expect(c.scope.correlationId).toBe(res.headers.get('x-correlation-id'));
    expect(c.deps.cfg.hostname).toBe('bridge.test');
    expect(typeof c.deps.state.getControl).toBe('function');
    expect(typeof c.deps.now()).toBe('number');
  });

  it('the entries seam replaces the request entries and resets with null', () => {
    const fake: Entries = { mail: null, calendar: null, contacts: null, m365: null, gmail: null };
    let seen: AppDeps | null = null;
    __setEntriesForTest((deps) => { seen = deps; return fake; });
    const cfg = parseConfig(envWith());
    const deps = { cfg } as AppDeps;
    const t = { deps, scope: testScope(), nonce: 'app-seam' };
    expect(requestEntries(t, { sctx: testServiceContext(captureLogger().log) })).toEqual(fake);
    expect(seen).toBe(deps);
    __setEntriesForTest(null);
    // With no family effective, the real entries are not built (constructors are never reached).
    const off = parseConfig(envWith({ CAP_MAIL_READ: 'false', CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false', CAP_CALENDAR_READ: 'false',
      CAP_CALENDAR_WRITE: 'false', CAP_CONTACTS_READ: 'false', CAP_CONTACTS_WRITE: 'false' }));
    expect(requestEntries({ deps: { cfg: off } as AppDeps, scope: testScope(), nonce: 'app-seam' }, { sctx: testServiceContext(captureLogger().log) })).toEqual({ mail: null, calendar: null, contacts: null, m365: null, gmail: null });
  });
});

describe('hard kill switch BRIDGE_DISABLED (SEC-14)', () => {
  it.each([['POST', '/mcp'], ['GET', '/mcp'], ['DELETE', '/mcp'], ['POST', '/token'], ['POST', '/mcp/anything'], ['GET', '/mcp/']])(
    '%s %s → 503 temporarily_unavailable before the front (no auth, no state, no egress)', async (method, path) => {
      const res = await run(path, { method, body: method === 'POST' ? '{}' : undefined }, { BRIDGE_DISABLED: 'true' });
      expect(res.status).toBe(503);
      expect(await res.json()).toEqual({ error: 'temporarily_unavailable' });
      expect(res.headers.get('content-type')).toBe('application/json; charset=utf-8');
      expectBase(res);
      expect(calls).toHaveLength(0);
    },
  );

  it.each(['/owner', '/owner/login', '/setup', '/authorize', '/.well-known/oauth-authorization-server', '/token/x', '/mcpx'])(
    'keeps %s working (goes to the front)', async (path) => {
      const res = await run(path, {}, { BRIDGE_DISABLED: 'true' });
      expect(res.status).toBe(200);
      expect(calls).toHaveLength(1);
    },
  );

  // Review R-4: the hard kill switch fails closed like every other switch; a near-miss typed during an incident kills.
  it.each(['TRUE', 'True', ' true', 'true\n', '1', 'yes', 'on', 'disabled', 'ture'])('BRIDGE_DISABLED=%j is a kill', async (v) => {
    for (const path of ['/mcp', '/token']) {
      const res = await run(path, { method: 'POST', body: '{}' }, { BRIDGE_DISABLED: v });
      expect(res.status, path).toBe(503);
      expect(await res.json()).toEqual({ error: 'temporarily_unavailable' });
    }
    expect(calls).toHaveLength(0);
  });

  it.each(['false', 'FALSE', ' False ', '', '  '])('BRIDGE_DISABLED=%j is not a kill', async (v) => {
    const res = await run('/mcp', { method: 'POST', body: '{}' }, { BRIDGE_DISABLED: v });
    expect(res.status).toBe(200);
    expect(calls).toHaveLength(1);
  });

  it('an absent BRIDGE_DISABLED is not a kill', async () => {
    const res = await run('/mcp', { method: 'POST', body: '{}' }, { BRIDGE_DISABLED: undefined });
    expect(res.status).toBe(200);
  });

  it('applies even when the rest of the config is broken', async () => {
    const res = await run('/token', { method: 'POST' }, { BRIDGE_DISABLED: 'true', PUBLIC_HOSTNAME: undefined, STATE: undefined });
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: 'temporarily_unavailable' });
  });
});

describe('fail-closed configuration', () => {
  it.each([
    ['missing PUBLIC_HOSTNAME', { PUBLIC_HOSTNAME: undefined }], ['invalid PUBLIC_HOSTNAME', { PUBLIC_HOSTNAME: 'Not A Host' }],
    ['missing OAUTH_KV', { OAUTH_KV: undefined }], ['missing STATE', { STATE: undefined }],
  ])('%s → 503 for every route, front never built', async (_l, over) => {
    for (const path of ['/mcp', '/owner', '/setup', '/']) {
      const res = await run(path, {}, over);
      expect(res.status, path).toBe(503);
      expect(await res.json()).toEqual({ error: 'temporarily_unavailable' });
      expectBase(res);
    }
    expect(calls).toHaveLength(0);
  });

  it('logs only a reason code for config failures', async () => {
    await run('/mcp', {}, { PUBLIC_HOSTNAME: 'Evil Host With Spaces' });
    const recs = logLines.map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(recs.some((r) => r.event === 'config' && r.reason === 'hostname_invalid')).toBe(true);
    expect(logLines.join('\n')).not.toContain('Evil Host');
  });
});

describe('response hardening (SEC-32)', () => {
  it('adds base headers, strips every Access-Control-* header and overrides cache headers from the front', async () => {
    respond = () => new Response('x', { status: 201, headers: {
      'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': '*', 'access-control-allow-headers': 'authorization',
      'Access-Control-Allow-Credentials': 'true', 'Access-Control-Expose-Headers': '*', 'Cache-Control': 'public, max-age=600',
      'X-Content-Type-Options': 'none', 'Referrer-Policy': 'unsafe-url', 'X-Front': 'kept',
    } });
    const res = await run('/.well-known/oauth-authorization-server', { headers: { Origin: 'https://evil.tld' } });
    expect(res.status).toBe(201);
    expectBase(res);
    expect(res.headers.get('x-front')).toBe('kept');
  });

  it('handles immutable front responses (redirects) and keeps Set-Cookie', async () => {
    respond = () => Response.redirect('https://claude.ai/api/mcp/auth_callback?code=abc&state=s', 302);
    const res = await run('/authorize');
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('https://claude.ai/api/mcp/auth_callback?code=abc&state=s');
    expectBase(res);

    respond = () => {
      const h = new Headers();
      h.append('Set-Cookie', '__Host-owner=a; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=600');
      h.append('Set-Cookie', '__Host-consent=b; Secure; HttpOnly; Path=/');
      return new Response(null, { status: 204, headers: h });
    };
    const res2 = await run('/owner/login/verify', { method: 'POST' });
    expect(res2.headers.getSetCookie()).toHaveLength(2);
    expectBase(res2);
  });

  it('the X-Correlation-Id cannot be set by the front', async () => {
    respond = () => new Response('x', { headers: { 'X-Correlation-Id': 'forged-by-front' } });
    const res = await run('/owner');
    expect(res.headers.get('x-correlation-id')).toBe(calls[0]!.scope.correlationId);
  });
});

describe('exceptions', () => {
  it.each([
    ['an Error carrying a secret', () => { throw new Error(`upstream failed: ${TEST_PASSWORD} owner@icloud.com`); }],
    ['a BridgeError', () => { throw new BridgeError('upstream_auth_failed', { hint: TEST_PASSWORD }); }],
    ['a thrown string', () => { throw TEST_PASSWORD; }],
    ['a rejected promise', () => Promise.reject(new TypeError(TEST_PASSWORD))],
  ])('%s → 500 {"error":"internal","correlationId"} with nothing leaked', async (_l, thrower) => {
    respond = thrower as unknown as () => Response;
    const res = await run('/owner?token=QUERYSECRET');
    expect(res.status).toBe(500);
    const cid = expectBase(res);
    const body = await res.text();
    expect(JSON.parse(body)).toEqual({ error: 'internal', correlationId: cid });
    const all = `${body}\n${logLines.join('\n')}`;
    expect(all).not.toContain(TEST_PASSWORD);
    expect(all).not.toContain('owner@icloud.com');
    expect(all).not.toContain('QUERYSECRET');
    const recs = logLines.map((l) => JSON.parse(l) as Record<string, unknown>);
    const ie = recs.find((r) => r.event === 'internal_error')!;
    expect(ie.cid).toBe(cid);
    expect(ie.route).toBe('/owner');
    expect(typeof ie.errName).toBe('string');
    expect(String(ie.errName)).not.toContain(TEST_PASSWORD);
  });

  it('a throwing front factory is also contained', async () => {
    __setFrontFactoryForTest(() => { throw new Error(TEST_PASSWORD); });
    const res = await run('/owner');
    expect(res.status).toBe(500);
    expect(logLines.join('\n')).not.toContain(TEST_PASSWORD);
  });
});

describe('request logging', () => {
  it('logs one request line with path only (no query), method, status, duration and cid', async () => {
    const res = await run('/authorize?code=SECRETCODE&state=x', { headers: { Authorization: `Bearer ${TEST_PASSWORD}`, Cookie: 'a=SECRETCOOKIE' } });
    const recs = logLines.map((l) => JSON.parse(l) as Record<string, unknown>);
    const req = recs.filter((r) => r.event === 'request');
    expect(req).toHaveLength(1);
    expect(req[0]).toMatchObject({ level: 'info', route: '/authorize', method: 'GET', status: 200, cid: res.headers.get('x-correlation-id') });
    expect(typeof req[0]!.durMs).toBe('number');
    const all = logLines.join('\n');
    for (const s of ['SECRETCODE', TEST_PASSWORD, 'SECRETCOOKIE', 'Bearer']) expect(all).not.toContain(s);
  });
});

describe('makeDeps', () => {
  it('builds deps whose egress is the pinned one (a foreign URL is refused before any I/O)', async () => {
    const env = envWith();
    const deps = makeDeps(env, parseConfig(env), captureLogger().log);
    let err: unknown;
    try {
      await deps.egress.davFetch({ service: 'caldav', method: 'GET', url: 'https://evil.tld/', timeoutMs: 1000, maxResponseBytes: 10 });
    } catch (e) { err = e; }
    expect(err).toBeInstanceOf(BridgeError);
    expect((err as BridgeError).code).toBe('internal');
    expect(Math.abs(deps.now() - Date.now())).toBeLessThan(1000);
  });
});

describe('handleScheduled', () => {
  it('never throws and skips maintenance when the config is broken', async () => {
    await expect(handleScheduled(envWith({ PUBLIC_HOSTNAME: undefined }))).resolves.toBeUndefined();
    await expect(handleScheduled(envWith({ STATE: undefined }))).resolves.toBeUndefined();
    const recs = logLines.map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(recs.filter((r) => r.event === 'config' && r.reason === 'maintenance_skipped')).toHaveLength(2);
  });
});
