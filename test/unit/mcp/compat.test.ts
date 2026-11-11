// normalizeMcpRequest and the handler's Host/Origin re-check (DESIGN §9.6, §3.1 steps 1 and 4).
import { describe, expect, it } from 'vitest';
import { checkHostAndOrigin, MCP_MAX_BODY_BYTES, normalizeMcpRequest, PROTOCOL_VERSION_META_KEY } from '../../../src/mcp/compat';

const cfg = { hostname: 'bridge.test', origin: 'https://bridge.test' };

function req(body: BodyInit | null, headers: Record<string, string> = {}, method = 'POST'): Request {
  return new Request('https://bridge.test/mcp', { method, headers: { 'Content-Type': 'application/json', ...headers }, body });
}

function modern(method: string, params: Record<string, unknown> = {}, version = '2026-07-28'): string {
  return JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: { ...params, _meta: { [PROTOCOL_VERSION_META_KEY]: version } } });
}

async function norm(r: Request): Promise<{ request: Request; parsedBody: unknown; adjustments: string[] }> {
  const out = await normalizeMcpRequest(r);
  if (out instanceof Response) throw new Error(`unexpected response ${out.status}`);
  return out;
}

describe('normalizeMcpRequest', () => {
  it('leaves non-POST requests alone', async () => {
    const r = new Request('https://bridge.test/mcp', { method: 'GET' });
    const out = await norm(r);
    expect(out.request).toBe(r);
    expect(out.adjustments).toEqual([]);
  });

  it('caps the body at 1 MiB: exactly the cap passes, one byte more is 413', async () => {
    const base = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping', params: { p: '' } });
    const fill = MCP_MAX_BODY_BYTES - base.length;
    const exact = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping', params: { p: 'x'.repeat(fill) } });
    expect(exact.length).toBe(MCP_MAX_BODY_BYTES);
    expect(await normalizeMcpRequest(req(exact))).not.toBeInstanceOf(Response);
    const over = await normalizeMcpRequest(req(exact + ' '));
    expect(over).toBeInstanceOf(Response);
    expect((over as Response).status).toBe(413);
  });

  it('refuses a body whose Content-Length declares more than the cap without reading it', async () => {
    let pulled = 0;
    const stream = new ReadableStream<Uint8Array>({ pull(c) { pulled++; c.enqueue(new Uint8Array(10)); c.close(); } });
    const r = new Request('https://bridge.test/mcp', { method: 'POST', headers: { 'Content-Length': String(MCP_MAX_BODY_BYTES + 1) }, body: stream });
    const out = await normalizeMcpRequest(r);
    expect((out as Response).status).toBe(413);
    expect(pulled).toBeLessThanOrEqual(1);
  });

  it('honours a smaller explicit cap', async () => {
    const out = await normalizeMcpRequest(req('{"jsonrpc":"2.0","id":1,"method":"ping"}'), 10);
    expect((out as Response).status).toBe(413);
  });

  it('passes non-JSON and non-object bodies through unparsed with the same bytes', async () => {
    for (const body of ['{oops', '"str"', '42', '']) {
      const out = await norm(req(body));
      expect(out.parsedBody).toBeUndefined();
      expect(await out.request.text()).toBe(body);
    }
  });

  it('refuses JSON-RPC batches (400, -32600)', async () => {
    const out = await normalizeMcpRequest(req('[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]'));
    expect((out as Response).status).toBe(400);
    expect(await (out as Response).json()).toMatchObject({ error: { code: -32600 } });
  });

  it('sets MCP-Protocol-Version, Mcp-Method and Mcp-Name from the envelope when missing', async () => {
    const out = await norm(req(modern('tools/call', { name: 'mail_search', arguments: {} })));
    expect(out.request.headers.get('mcp-protocol-version')).toBe('2026-07-28');
    expect(out.request.headers.get('mcp-method')).toBe('tools/call');
    expect(out.request.headers.get('mcp-name')).toBe('mail_search');
    expect(out.adjustments).toEqual(['version_header_set', 'method_header_set', 'name_header_set']);
    expect((out.parsedBody as { method: string }).method).toBe('tools/call');
  });

  it('overrides an older header (the anthropics/claude-code#93290 mismatch) and differing method/name', async () => {
    const out = await norm(req(modern('tools/call', { name: 'mail_get', arguments: {} }), {
      'Mcp-Protocol-Version': '2025-11-25', 'Mcp-Method': 'tools/list', 'Mcp-Name': 'other',
    }));
    expect(out.request.headers.get('mcp-protocol-version')).toBe('2026-07-28');
    expect(out.request.headers.get('mcp-method')).toBe('tools/call');
    expect(out.request.headers.get('mcp-name')).toBe('mail_get');
    expect(out.adjustments).toHaveLength(3);
  });

  it('makes no adjustment when the headers already match', async () => {
    const out = await norm(req(modern('tools/call', { name: 'mail_get' }), {
      'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': 'tools/call', 'Mcp-Name': 'mail_get',
    }));
    expect(out.adjustments).toEqual([]);
  });

  it('takes Mcp-Name from params.uri for resources/read and from params.name for prompts/get only', async () => {
    const a = await norm(req(modern('resources/read', { uri: 'x://a' })));
    expect(a.request.headers.get('mcp-name')).toBe('x://a');
    const b = await norm(req(modern('prompts/get', { name: 'p' })));
    expect(b.request.headers.get('mcp-name')).toBe('p');
    const c = await norm(req(modern('tools/list', { name: 'ignored' })));
    expect(c.request.headers.get('mcp-name')).toBeNull();
  });

  it('never sets a header value that is not visible ASCII ≤ 128 chars', async () => {
    const out = await norm(req(modern('tools/call', { name: 'na me' })));
    expect(out.request.headers.get('mcp-name')).toBeNull();
    const long = await norm(req(modern('tools/call', { name: 'n'.repeat(129) })));
    expect(long.request.headers.get('mcp-name')).toBeNull();
    const badVersion = await norm(req(modern('tools/list', {}, '2026-07-28\r\nX-Evil: 1')));
    expect(badVersion.request.headers.get('mcp-protocol-version')).toBeNull();
    expect(badVersion.request.headers.get('x-evil')).toBeNull();
  });

  it('removes a 2026+ version header when the body has no envelope; keeps 2025 headers', async () => {
    const legacyBody = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}';
    const a = await norm(req(legacyBody, { 'MCP-Protocol-Version': '2026-07-28' }));
    expect(a.request.headers.get('mcp-protocol-version')).toBeNull();
    expect(a.adjustments).toEqual(['version_header_removed']);
    const b = await norm(req(legacyBody, { 'MCP-Protocol-Version': '2027-01-01' }));
    expect(b.adjustments).toEqual(['version_header_removed']);
    const c = await norm(req(legacyBody, { 'MCP-Protocol-Version': '2025-06-18' }));
    expect(c.request.headers.get('mcp-protocol-version')).toBe('2025-06-18');
    expect(c.adjustments).toEqual([]);
  });

  it('re-creates the request with the same bytes and parsed body', async () => {
    const body = modern('tools/list');
    const out = await norm(req(body));
    expect(await out.request.text()).toBe(body);
    expect(out.request.method).toBe('POST');
    expect(out.request.url).toBe('https://bridge.test/mcp');
  });
});

describe('checkHostAndOrigin', () => {
  const mk = (url: string, headers: Record<string, string> = {}) => new Request(url, { method: 'POST', headers });

  it('accepts the configured host with no Origin or an allowed Origin', () => {
    expect(checkHostAndOrigin(mk('https://bridge.test/mcp'), cfg)).toBeNull();
    for (const o of ['https://bridge.test', 'https://claude.ai', 'https://claude.com']) {
      expect(checkHostAndOrigin(mk('https://bridge.test/mcp', { Origin: o }), cfg)).toBeNull();
    }
  });

  it('rejects a foreign Origin with 403', () => {
    for (const o of ['https://evil.example', 'null', 'https://claude.ai.evil.example', 'http://bridge.test', 'https://bridge.test:8443']) {
      expect(checkHostAndOrigin(mk('https://bridge.test/mcp', { Origin: o }), cfg)?.status).toBe(403);
    }
  });

  it('rejects a foreign host or port with 404', () => {
    expect(checkHostAndOrigin(mk('https://evil.example/mcp'), cfg)?.status).toBe(404);
    expect(checkHostAndOrigin(mk('https://bridge.test:8443/mcp'), cfg)?.status).toBe(404);
  });
});
