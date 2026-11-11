// The /mcp handler end to end below the provider (DESIGN §2.2, §9.6; SEC-1 (T part), SEC-16, SEC-31, SEC-41).
import { afterEach, describe, expect, it } from 'vitest';
import {
  CLIENT_ID, expectNoCanary, goodCtx, harness, LEGACY, listTools, MODERN, modernRequest, post, readRpc, resetSeam, textOf,
  type ToolResult,
} from './helpers';

afterEach(resetSeam);

function legacy(method: string, params: Record<string, unknown> = {}, id: number | null = 1): Record<string, unknown> {
  return id === null ? { jsonrpc: '2.0', method, params } : { jsonrpc: '2.0', id, method, params };
}

const INIT_PARAMS = { protocolVersion: LEGACY, capabilities: {}, clientInfo: { name: 'claude', version: '1' } };

describe('2026-07-28 stateless requests', () => {
  it('serves tools/list and tools/call with _meta envelope and MCP-Protocol-Version / Mcp-Method / Mcp-Name headers', async () => {
    const h = harness();
    const tools = await listTools(h);
    expect(tools.map((t) => t.name)).toContain('account_info');
    const { body, headers } = modernRequest('tools/call', { name: 'account_info', arguments: {} });
    const res = await post(h, body, { headers });
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('application/json');
    expect(res.headers.get('mcp-session-id')).toBeNull();
    const msg = await readRpc(h, res);
    const doc = JSON.parse(textOf(msg.result as ToolResult));
    expect(doc.result.ownerTimeZone).toBe('UTC');
    expectNoCanary(h);
  });

  it('answers server/discover with cache hints', async () => {
    const h = harness();
    const { body, headers } = modernRequest('server/discover');
    const res = await post(h, body, { headers });
    expect(res.status).toBe(200);
    const msg = await readRpc(h, res);
    const result = msg.result as Record<string, unknown>;
    expect(result).toBeDefined();
    expect(JSON.stringify(result)).toContain('icloud-mcp-bridge');
    expect(result.ttlMs).toBe(300_000);
    expect(result.cacheScope).toBe('private');
  });

  it('repairs missing Mcp-Method and Mcp-Name headers and logs the adjustments', async () => {
    const h = harness();
    const { body } = modernRequest('tools/call', { name: 'account_info', arguments: {} });
    const res = await post(h, body, { headers: { 'MCP-Protocol-Version': MODERN } });
    expect(res.status).toBe(200);
    const msg = await readRpc(h, res);
    expect((msg.result as ToolResult).isError).not.toBe(true);
    const adjust = h.records().filter((r) => r.event === 'compat').map((r) => r.adjust);
    expect(adjust).toEqual(expect.arrayContaining(['method_header_set', 'name_header_set']));
  });

  it('accepts the mismatched-header client bug (older Mcp-Protocol-Version with a 2026 envelope)', async () => {
    const h = harness();
    const { body } = modernRequest('tools/call', { name: 'account_info', arguments: {} });
    const res = await post(h, body, {
      headers: { 'Mcp-Protocol-Version': '2025-11-25', 'Mcp-Method': 'tools/call', 'Mcp-Name': 'account_info' },
    });
    expect(res.status).toBe(200);
    const msg = await readRpc(h, res);
    expect(msg.error).toBeUndefined();
    expect((msg.result as ToolResult).isError).not.toBe(true);
    expect(h.records().some((r) => r.event === 'compat' && r.adjust === 'version_header_set')).toBe(true);
  });

  it('serves a request with every header missing (body is authoritative)', async () => {
    const h = harness();
    const { body } = modernRequest('tools/list', {}, { headers: false });
    const res = await post(h, body);
    expect(res.status).toBe(200);
    const msg = await readRpc(h, res);
    expect(Array.isArray((msg.result as { tools: unknown[] }).tools)).toBe(true);
  });
});

describe('2025-era stateless requests (no session)', () => {
  it('initialize, then tools/list, then tools/call, each on a fresh request without a session id', async () => {
    const h = harness();
    const r1 = await post(h, legacy('initialize', INIT_PARAMS));
    expect(r1.status).toBe(200);
    expect(r1.headers.get('mcp-session-id')).toBeNull();
    const m1 = await readRpc(h, r1);
    expect((m1.result as { serverInfo: { name: string } }).serverInfo.name).toBe('icloud-mcp-bridge');
    expect((m1.result as { instructions: string }).instructions).toContain('⟦untrusted⟧');

    const n = await post(h, legacy('notifications/initialized', {}, null), { headers: { 'MCP-Protocol-Version': LEGACY } });
    expect(n.status).toBe(202);

    const r2 = await post(h, legacy('tools/list', {}, 2), { headers: { 'MCP-Protocol-Version': LEGACY } });
    expect(r2.status).toBe(200);
    const m2 = await readRpc(h, r2);
    expect((m2.result as { tools: { name: string }[] }).tools.map((t) => t.name)).toContain('mail_send');

    const r3 = await post(h, legacy('tools/call', { name: 'account_info', arguments: {} }, 3), { headers: { 'MCP-Protocol-Version': LEGACY } });
    expect(r3.status).toBe(200);
    const m3 = await readRpc(h, r3);
    expect((m3.result as ToolResult).isError).not.toBe(true);
    expectNoCanary(h);
  });

  it('works with no version header at all', async () => {
    const h = harness();
    const r = await post(h, legacy('tools/call', { name: 'mail_list_folders', arguments: {} }, 9));
    expect(r.status).toBe(200);
    const m = await readRpc(h, r);
    expect((m.result as ToolResult).isError).not.toBe(true);
    expect(h.fake.callsTo('mail', 'listFolders')).toHaveLength(1);
  });

  it('removes a 2026+ version header that arrives without an envelope (served as legacy)', async () => {
    const h = harness();
    const r = await post(h, legacy('tools/list', {}, 4), { headers: { 'MCP-Protocol-Version': MODERN } });
    expect(r.status).toBe(200);
    const m = await readRpc(h, r);
    expect(m.error).toBeUndefined();
    expect(h.records().some((x) => x.event === 'compat' && x.adjust === 'version_header_removed')).toBe(true);
  });

  it('ignores a client-sent Mcp-Session-Id and never returns one (SEC-41)', async () => {
    const h = harness();
    const r = await post(h, legacy('tools/list', {}, 5), { headers: { 'MCP-Protocol-Version': LEGACY, 'Mcp-Session-Id': 'attacker-chosen' } });
    expect(r.status).toBe(200);
    expect(r.headers.get('mcp-session-id')).toBeNull();
    const m = await readRpc(h, r);
    expect(m.error).toBeUndefined();
  });
});

describe('HTTP rules', () => {
  it('GET and DELETE → 405', async () => {
    const h = harness();
    for (const method of ['GET', 'DELETE']) {
      const r = await post(h, null, { method });
      expect(r.status).toBe(405);
      expect(r.headers.get('allow')).toBe('POST');
    }
    expect(h.fake.calls).toHaveLength(0);
  });

  it('a foreign Origin → 403; the bridge origin and Claude origins are allowed', async () => {
    const h = harness();
    const { body, headers } = modernRequest('tools/list');
    const bad = await post(h, body, { headers: { ...headers, Origin: 'https://evil.example' } });
    expect(bad.status).toBe(403);
    const nul = await post(h, body, { headers: { ...headers, Origin: 'null' } });
    expect(nul.status).toBe(403);
    for (const origin of ['https://bridge.test', 'https://claude.ai', 'https://claude.com']) {
      const ok = await post(h, modernRequest('tools/list').body, { headers: { ...modernRequest('tools/list').headers, Origin: origin } });
      expect(ok.status).toBe(200);
    }
  });

  it('a wrong host → 404', async () => {
    const h = harness();
    const { body, headers } = modernRequest('tools/list');
    expect((await post(h, body, { headers, url: 'https://evil.example/mcp' })).status).toBe(404);
    expect((await post(h, body, { headers, url: 'https://bridge.test:8443/mcp' })).status).toBe(404);
  });

  it('an oversized body → 413 before any server is built (declared and streamed)', async () => {
    const h = harness();
    const big = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { pad: 'x'.repeat(1_048_600) } });
    const r1 = await post(h, null, { rawBody: big });
    expect(r1.status).toBe(413);
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        const chunk = new TextEncoder().encode('x'.repeat(300_000));
        for (let i = 0; i < 4; i++) c.enqueue(chunk);
        c.close();
      },
    });
    const r2 = await post(h, null, { rawBody: stream });
    expect(r2.status).toBe(413);
    expect(h.fake.calls).toHaveLength(0);
    expect(h.fake.contexts).toHaveLength(0);
  });

  it('a non-JSON body and a batch get JSON-RPC/HTTP errors, never a tool call', async () => {
    const h = harness();
    const r1 = await post(h, null, { rawBody: '{not json' });
    expect(r1.status).toBeGreaterThanOrEqual(400);
    const before = h.fake.contexts.length;
    const r2 = await post(h, [legacy('tools/call', { name: 'mail_list_folders', arguments: {} }, 1)]);
    expect(r2.status).toBe(400);
    expect(((await r2.json()) as { error: { code: number } }).error.code).toBe(-32600);
    expect(h.fake.callsTo('mail', 'listFolders')).toHaveLength(0);
    expect(h.fake.contexts).toHaveLength(before);   // the batch never reached the SDK
  });
});

describe('auth props (SEC-1, T part)', () => {
  const cases: [string, ReturnType<typeof goodCtx>][] = [
    ['no ctx.props', { auth: goodCtx().auth }],
    ['props.v !== 1', goodCtx({ props: { v: 2 } })],
    ['no ctx.auth', { props: { v: 1 } }],
    ['scope without mcp', goodCtx({ scope: ['offline_access'] })],
    ['foreign client id', goodCtx({ clientId: 'someone-else' })],
  ];
  for (const [name, ctx] of cases) {
    it(`${name} → 401 invalid_token, no service built`, async () => {
      const h = harness();
      const { body, headers } = modernRequest('tools/call', { name: 'mail_list_folders', arguments: {} });
      const r = await post(h, body, { headers, ctx });
      expect(r.status).toBe(401);
      expect(await r.json()).toEqual({ error: 'invalid_token' });
      expect(h.fake.contexts).toHaveLength(0);
      expect(h.egressCalls).toHaveLength(0);
      expect(h.records().some((x) => x.event === 'auth_reject')).toBe(true);
    });
  }

  it('loads the control state when the edge guard did not store it', async () => {
    const h = harness({ presetControl: false });
    const tools = await listTools(h);
    expect(tools.length).toBeGreaterThan(1);
    expect(h.state.callCount('getControl')).toBeGreaterThanOrEqual(1);
    h.state.oauthClientId = null;
    const h2 = harness({ presetControl: false });
    h2.state.oauthClientId = null;
    const r = await post(h2, modernRequest('tools/list').body, { headers: modernRequest('tools/list').headers });
    expect(r.status).toBe(401);
  });

  it('cimd mode: only the configured client metadata URL is accepted', async () => {
    const h = harness({ env: { OAUTH_CLIENT_MODE: 'cimd' } });
    const ok = await post(h, modernRequest('tools/list').body, {
      headers: modernRequest('tools/list').headers, ctx: goodCtx({ clientId: 'https://claude.ai/oauth/mcp-oauth-client-metadata' }),
    });
    expect(ok.status).toBe(200);
    const bad = await post(h, modernRequest('tools/list').body, { headers: modernRequest('tools/list').headers, ctx: goodCtx({ clientId: CLIENT_ID }) });
    expect(bad.status).toBe(401);
  });
});

describe('services are built lazily per request', () => {
  it('one ServiceContext per request carrying the correlation id', async () => {
    const h = harness();
    await listTools(h);
    expect(h.fake.contexts).toHaveLength(1);
    expect(h.fake.contexts[0]!.correlationId).toBe(h.scope.correlationId);
    expect(h.fake.contexts[0]!.deadlineAt).toBeGreaterThan(Date.now());
  });
});
