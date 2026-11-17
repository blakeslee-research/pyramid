// The MCP library's response mode: forced 'json' versus 'auto' (src/mcp/handler.ts uses 'auto').
//
// Why the switch is safe: for everything this server serves the two modes must be indistinguishable. A differential
// test builds the same server twice through the library (once per mode), sends both the same request and requires the
// same status, every response header and the same body bytes, over a matrix of requests × protocol era × Accept header
// × progress token × how the request reaches the library. A second test runs the same matrix through the real handler
// and requires one JSON body per modern-era reply (never an event stream) and nothing logged through console.
//
// Why the matrix is enough: in 'auto' the library upgrades a reply to an event stream only when something emits a
// message tied to the request before its result. The library never does that by itself, and no code under src/ may
// (test/security/source-scan.test.ts, "no server-initiated MCP messages"). Lifting that rule means revisiting this file.
import { createMcpHandler, McpServer, type AuthInfo } from '@modelcontextprotocol/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { createServices } from '../../../src/services/registry';
import { makeServiceContext } from '../../../src/core/context';
import { BridgeError } from '../../../src/core/errors';
import { MCP_MAX_BODY_BYTES, normalizeMcpRequest } from '../../../src/mcp/compat';
import { createMcpApiHandler } from '../../../src/mcp/handler';
import { buildServer, type ToolDeps } from '../../../src/mcp/server';
import { goodCtx, harness, LEGACY, MODERN, resetSeam, type Harness } from './helpers';

afterEach(() => {
  resetSeam();
  vi.restoreAllMocks();
});

const WARNING = "responseMode: 'json' drops mid-call notifications";
const FIXED_NOW = Date.UTC(2026, 10, 12, 12, 0, 0);
const NONCE = 'abcdEFGH';

type Mode = 'json' | 'auto';
const MODES: readonly Mode[] = ['json', 'auto'];
type Era = 'modern' | 'legacy';
const ERAS: readonly Era[] = ['modern', 'legacy'];
/** Accept header values: JSON only, event stream only, both in each order, absent (null). */
const ACCEPTS: readonly (string | null)[] = ['application/json', 'text/event-stream', 'application/json, text/event-stream', 'text/event-stream, application/json', null];
/** How the request reaches the library: as it arrives, or after src/mcp/compat.ts normalized it the way handler.ts does. */
type Path = 'raw' | 'normalized';
const PATHS: readonly Path[] = ['raw', 'normalized'];

interface Spec { method: string; headers: Record<string, string>; body: string | null }

interface Cell {
  /** Unique name of the request. */
  name: string;
  /** True when the request carries a JSON-RPC object that can hold a progress token (the progress dimension applies). */
  rpc: boolean;
  /** False for requests that are not served as a normal request/response exchange (a listen stream). */
  exchange?: boolean;
  /** Per-server setup (service fakes), run on each fresh harness. */
  setup?: (h: Harness) => void;
  build: (era: Era, progress: boolean) => Spec;
}

let nextId = 100;

function rpcSpec(era: Era, method: string, params: Record<string, unknown>, o: { progress: boolean; notification?: boolean }): Spec {
  const meta: Record<string, unknown> = o.progress ? { progressToken: 'pt-1' } : {};
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  let p: Record<string, unknown>;
  if (era === 'modern') {
    p = {
      ...params,
      _meta: {
        ...meta,
        'io.modelcontextprotocol/protocolVersion': MODERN, 'io.modelcontextprotocol/clientCapabilities': {},
        'io.modelcontextprotocol/clientInfo': { name: 'test-client', version: '1' },
      },
    };
    headers['MCP-Protocol-Version'] = MODERN;
    headers['Mcp-Method'] = method;
    if (method === 'tools/call' && typeof params.name === 'string') headers['Mcp-Name'] = params.name;
  } else {
    p = o.progress ? { ...params, _meta: meta } : { ...params };
    if (method !== 'initialize') headers['MCP-Protocol-Version'] = LEGACY;
  }
  const msg: Record<string, unknown> = { jsonrpc: '2.0', method, params: p };
  if (o.notification !== true) msg.id = nextId++;
  return { method: 'POST', headers, body: JSON.stringify(msg) };
}

const call = (name: string, args: unknown): Record<string, unknown> => ({ name, arguments: args });
const INIT = { protocolVersion: LEGACY, capabilities: {}, clientInfo: { name: 'claude', version: '1' } };

/** A body that is not a single-object RPC, with the era's protocol header only. */
function rawSpec(era: Era, o: { method?: string; body: string | null; contentType?: string | null }): Spec {
  const headers: Record<string, string> = {};
  if (o.contentType !== null) headers['Content-Type'] = o.contentType ?? 'application/json';
  headers['MCP-Protocol-Version'] = era === 'modern' ? MODERN : LEGACY;
  return { method: o.method ?? 'POST', headers, body: o.body };
}

const BIG = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { pad: 'x'.repeat(MCP_MAX_BODY_BYTES + 100) } });

const CELLS: readonly Cell[] = [
  { name: 'tools/list', rpc: true, build: (e, p) => rpcSpec(e, 'tools/list', {}, { progress: p }) },
  { name: 'read tool: mail_list_folders', rpc: true, build: (e, p) => rpcSpec(e, 'tools/call', call('mail_list_folders', {}), { progress: p }) },
  { name: 'read tool: account_info', rpc: true, build: (e, p) => rpcSpec(e, 'tools/call', call('account_info', {}), { progress: p }) },
  {
    name: 'write tool: contacts_upsert', rpc: true,
    build: (e, p) => rpcSpec(e, 'tools/call', call('contacts_upsert', { account: 'icloud', fields: { fullName: 'Grace Hopper', emails: [{ value: 'grace@example.org', label: 'work' }] }, idempotencyKey: 'upsert-key-01' }), { progress: p }),
  },
  {
    name: 'write tool: mail_draft', rpc: true,
    build: (e, p) => rpcSpec(e, 'tools/call', call('mail_draft', { account: 'icloud', to: ['friend@example.org'], subject: 'Hi', body: 'Hello', idempotencyKey: 'draft-key-0001' }), { progress: p }),
  },
  { name: 'validation failure: mail_get without id', rpc: true, build: (e, p) => rpcSpec(e, 'tools/call', call('mail_get', {}), { progress: p }) },
  { name: 'validation failure: arguments not an object', rpc: true, build: (e, p) => rpcSpec(e, 'tools/call', call('mail_search', 'nope'), { progress: p }) },
  {
    name: 'tool error: service throws busy', rpc: true,
    setup: (h) => { h.fake.mail.impl.listFolders = async () => { throw new BridgeError('busy', { retryAfterSec: 3 }); }; },
    build: (e, p) => rpcSpec(e, 'tools/call', call('mail_list_folders', {}), { progress: p }),
  },
  {
    name: 'tool error: service throws an unexpected Error', rpc: true,
    setup: (h) => { h.fake.mail.impl.listFolders = async () => { throw new Error('boom'); }; },
    build: (e, p) => rpcSpec(e, 'tools/call', call('mail_list_folders', {}), { progress: p }),
  },
  { name: 'unknown tool', rpc: true, build: (e, p) => rpcSpec(e, 'tools/call', call('no_such_tool', {}), { progress: p }) },
  { name: 'ping', rpc: true, build: (e, p) => rpcSpec(e, 'ping', {}, { progress: p }) },
  { name: 'initialize', rpc: true, build: (e, p) => rpcSpec(e, 'initialize', e === 'legacy' ? INIT : { ...INIT, protocolVersion: MODERN }, { progress: p }) },
  { name: 'server/discover', rpc: true, build: (e, p) => rpcSpec(e, 'server/discover', {}, { progress: p }) },
  { name: 'prompts/list (not offered)', rpc: true, build: (e, p) => rpcSpec(e, 'prompts/list', {}, { progress: p }) },
  { name: 'resources/list (not offered)', rpc: true, build: (e, p) => rpcSpec(e, 'resources/list', {}, { progress: p }) },
  { name: 'logging/setLevel', rpc: true, build: (e, p) => rpcSpec(e, 'logging/setLevel', { level: 'debug' }, { progress: p }) },
  { name: 'completion/complete', rpc: true, build: (e, p) => rpcSpec(e, 'completion/complete', { ref: { type: 'ref/prompt', name: 'x' }, argument: { name: 'a', value: 'b' } }, { progress: p }) },
  { name: 'unknown method', rpc: true, build: (e, p) => rpcSpec(e, 'foo/bar', {}, { progress: p }) },
  { name: 'client notification: initialized', rpc: true, build: (e, p) => rpcSpec(e, 'notifications/initialized', {}, { progress: p, notification: true }) },
  { name: 'client notification: cancelled', rpc: true, build: (e, p) => rpcSpec(e, 'notifications/cancelled', { requestId: 7, reason: 'x' }, { progress: p, notification: true }) },
  { name: 'client notification: unknown', rpc: true, build: (e, p) => rpcSpec(e, 'notifications/whatever', {}, { progress: p, notification: true }) },
  { name: 'subscriptions/listen (stream)', rpc: true, exchange: false, build: (e, p) => rpcSpec(e, 'subscriptions/listen', { notifications: { toolsListChanged: true } }, { progress: p }) },
  { name: 'malformed JSON', rpc: false, build: (e) => rawSpec(e, { body: '{not json' }) },
  { name: 'empty body', rpc: false, build: (e) => rawSpec(e, { body: '' }) },
  { name: 'JSON that is not an object', rpc: false, build: (e) => rawSpec(e, { body: '42' }) },
  { name: 'batch of tools/list', rpc: false, build: (e) => rawSpec(e, { body: JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'tools/list' }, { jsonrpc: '2.0', id: 2, method: 'ping' }]) }) },
  { name: 'body over the size limit', rpc: false, build: (e) => rawSpec(e, { body: BIG }) },
  { name: 'wrong content type', rpc: false, build: (e) => rawSpec(e, { body: '{}', contentType: 'text/plain' }) },
  { name: 'GET', rpc: false, build: (e) => rawSpec(e, { method: 'GET', body: null, contentType: null }) },
  { name: 'DELETE', rpc: false, build: (e) => rawSpec(e, { method: 'DELETE', body: null, contentType: null }) },
  { name: 'PUT with a body', rpc: false, build: (e) => rawSpec(e, { method: 'PUT', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) }) },
];

interface Concrete { cell: Cell; era: Era; accept: string | null; progress: boolean; spec: Spec }

/** Every combination: progress applies only to RPC objects. */
function matrix(): Concrete[] {
  const out: Concrete[] = [];
  for (const cell of CELLS) {
    for (const era of ERAS) {
      for (const accept of ACCEPTS) {
        for (const progress of cell.rpc ? [false, true] : [false]) {
          const spec = cell.build(era, progress);
          out.push({ cell, era, accept, progress, spec: { ...spec, headers: accept === null ? spec.headers : { ...spec.headers, Accept: accept } } });
        }
      }
    }
  }
  return out;
}

const label = (c: Concrete, path?: Path): string =>
  `${c.cell.name} | ${c.era} | accept=${c.accept ?? '(none)'} | progress=${c.progress}${path === undefined ? '' : ` | ${path}`}`;

function toRequest(spec: Spec, signal?: AbortSignal): Request {
  const init: RequestInit = { method: spec.method, headers: new Headers(spec.headers), ...(signal ? { signal } : {}) };
  if (spec.body !== null && spec.method !== 'GET' && spec.method !== 'HEAD') init.body = spec.body;
  return new Request('https://bridge.test/mcp', init);
}

const hex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

interface Observed { status: number; headers: [string, string][]; body: string; contentType: string; stream: boolean }

/** Status, every header, and the body bytes. A listen stream never ends: its first chunk is read, then it is cancelled. */
async function observe(res: Response, exchange: boolean): Promise<Observed> {
  const headers = [...res.headers.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : 1));
  const contentType = res.headers.get('content-type') ?? '';
  let bytes: Uint8Array;
  if (exchange) {
    bytes = new Uint8Array(await res.arrayBuffer());
  } else if (res.body === null) {
    bytes = new Uint8Array(0);
  } else {
    const reader = res.body.getReader();
    const first = await Promise.race([reader.read(), new Promise<{ done: true; value: undefined }>((r) => setTimeout(() => r({ done: true, value: undefined }), 1000))]);
    bytes = first.value ?? new Uint8Array(0);
    await reader.cancel().catch(() => undefined);
  }
  return { status: res.status, headers, body: hex(bytes), contentType, stream: contentType.includes('text/event-stream') };
}

/** The server exactly as handler.ts builds it, in a fresh harness (fresh fake state: a write is never a replay). */
function freshServer(cell: Cell): { h: Harness; toolDeps: ToolDeps; authInfo: AuthInfo } {
  const h = harness({ now: () => FIXED_NOW });
  cell.setup?.(h);
  let services: ReturnType<typeof createServices> | undefined;
  const toolDeps: ToolDeps = {
    deps: h.deps, scope: h.scope, nonce: NONCE,
    services: () => (services ??= createServices(h.deps, makeServiceContext(h.scope, h.deps.log))),
  };
  const authInfo: AuthInfo = { token: 'tok-abc', clientId: 'client-own-1', scopes: ['mcp'], resource: new URL('https://bridge.test/mcp') };
  return { h, toolDeps, authInfo };
}

/** One request through the library built with `mode`, with the handler's other options. */
async function viaLibrary(mode: Mode, c: Concrete, path: Path, signal?: AbortSignal): Promise<Observed> {
  const { toolDeps, authInfo } = freshServer(c.cell);
  const lib = createMcpHandler(() => buildServer(toolDeps), {
    legacy: 'stateless', responseMode: mode, keepAliveMs: 0, maxRequestBodySize: MCP_MAX_BODY_BYTES, onerror: () => undefined,
  });
  try {
    let req = toRequest(c.spec, signal);
    let parsedBody: unknown;
    if (path === 'normalized') {
      const n = await normalizeMcpRequest(req, MCP_MAX_BODY_BYTES);
      if (n instanceof Response) return await observe(n, true);
      req = n.request;
      parsedBody = n.parsedBody;
    }
    const res = await lib.fetch(req, { ...(parsedBody !== undefined ? { parsedBody } : {}), authInfo });
    return await observe(res, c.cell.exchange !== false);
  } finally {
    await lib.close();
  }
}

let consoleCalls: string[] = [];
function spyConsole(): void {
  consoleCalls = [];
  for (const m of ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const) {
    vi.spyOn(console, m).mockImplementation((...a: unknown[]) => { consoleCalls.push(`${m}: ${a.map(String).join(' ')}`); });
  }
}

/** The outcomes of the 530 requests per path (identical in both modes): reply kind and status distribution. */
const PINNED: Record<Path, { seen: { sse: number; json: number; empty: number }; statuses: Record<number, number> }> = {
  raw: { seen: { sse: 88, json: 400, empty: 42 }, statuses: { 200: 198, 202: 42, 400: 20, 404: 70, 405: 30, 406: 150, 413: 10, 415: 10 } },
  normalized: { seen: { sse: 86, json: 402, empty: 42 }, statuses: { 200: 196, 202: 42, 400: 28, 404: 70, 405: 30, 406: 144, 413: 10, 415: 10 } },
};

describe('library: forced json and auto are indistinguishable for everything this server serves', () => {
  const all = matrix();
  // The forced-json handlers built here make the library print its warning each time; keep it out of the test output.
  beforeEach(() => { vi.spyOn(console, 'warn').mockImplementation(() => undefined); });

  it('the matrix has the pinned size and covers every dimension value', () => {
    const rpcCells = CELLS.filter((c) => c.rpc).length;
    const rawCells = CELLS.length - rpcCells;
    expect(CELLS.length).toBe(31);
    expect(rpcCells).toBe(22);
    expect(rawCells).toBe(9);
    expect(all.length).toBe(rpcCells * ERAS.length * ACCEPTS.length * 2 + rawCells * ERAS.length * ACCEPTS.length);
    expect(all.length).toBe(530);
    expect(all.length * PATHS.length * MODES.length).toBe(2_120);
    expect(new Set(all.map((c) => c.era))).toEqual(new Set(ERAS));
    expect(new Set(all.map((c) => c.accept))).toEqual(new Set(ACCEPTS));
    expect(new Set(all.map((c) => c.progress))).toEqual(new Set([false, true]));
    // Each request kind the task names is present.
    const names = CELLS.map((c) => c.name).join('\n');
    for (const want of ['tools/list', 'read tool', 'write tool', 'validation failure', 'tool error', 'unknown tool', 'ping', 'initialize', 'server/discover',
      'client notification', 'unknown method', 'malformed JSON', 'batch', 'size limit', 'GET', 'DELETE', 'PUT']) expect(names).toContain(want);
    // Progress tokens really are in the bodies and the Accept header really is absent where it should be.
    expect(all.filter((c) => c.progress).every((c) => c.spec.body?.includes('pt-1'))).toBe(true);
    expect(all.filter((c) => c.accept === null).every((c) => !('Accept' in c.spec.headers))).toBe(true);
  });

  for (const path of PATHS) {
    it(`status, every header and the body bytes are identical in both modes (${path} path)`, async () => {
      const differences: string[] = [];
      const seen = { sse: 0, json: 0, empty: 0 };
      const statuses = new Map<number, number>();
      /** Per dimension value: cells compared, and how many of them differed. */
      const byValue = new Map<string, { compared: number; differed: number }>();
      /** Modern-era cells whose auto-mode reply was an event stream (only the listen stream may be). */
      const modernStreams = new Set<string>();
      for (const c of all) {
        const ac = new AbortController();
        const a = await viaLibrary('json', c, path, ac.signal);
        const b = await viaLibrary('auto', c, path, ac.signal);
        ac.abort();
        const differs = JSON.stringify(a) !== JSON.stringify(b);
        if (differs) differences.push(`${label(c, path)}\n  json: ${JSON.stringify(a)}\n  auto: ${JSON.stringify(b)}`);
        for (const key of [`era=${c.era}`, `accept=${c.accept ?? '(none)'}`, `progress=${c.progress}`, `request=${c.cell.name}`]) {
          const t = byValue.get(key) ?? { compared: 0, differed: 0 };
          t.compared++;
          if (differs) t.differed++;
          byValue.set(key, t);
        }
        statuses.set(b.status, (statuses.get(b.status) ?? 0) + 1);
        if (b.stream) seen.sse++;
        else if (b.body === '') seen.empty++;
        else seen.json++;
        if (b.stream && c.era === 'modern') modernStreams.add(c.cell.name);
      }
      expect(differences).toEqual([]);
      // Every value of every dimension was compared, and none of them differed.
      expect([...byValue.keys()].length).toBe(ERAS.length + ACCEPTS.length + 2 + CELLS.length);
      for (const [key, t] of byValue) expect(t, key).toEqual({ compared: t.compared, differed: 0 });
      expect(byValue.get('era=modern')!.compared).toBe(all.filter((c) => c.era === 'modern').length);
      expect(byValue.get('progress=true')!.compared).toBe(all.filter((c) => c.progress).length);
      // In the modern era only the listen stream is an event stream, in both modes (the library serves it as SSE regardless).
      expect([...modernStreams]).toEqual(['subscriptions/listen (stream)']);
      // Not vacuous, and pinned: what the matrix reaches (successes, 202s for notifications, every rejection, and the event
      // streams: the legacy leg's tool answers and the listen stream). A library upgrade that moves any of this shows here.
      expect({ seen, statuses: Object.fromEntries([...statuses].sort((x, y) => x[0] - y[0])) }).toEqual(PINNED[path]);
    }, 600_000);
  }

  it('the comparison would notice a difference (self-check: forced sse differs from json on a tool call)', async () => {
    const c = all.find((x) => x.cell.name === 'read tool: mail_list_folders' && x.era === 'modern' && x.accept === 'application/json' && !x.progress)!;
    const { toolDeps, authInfo } = freshServer(c.cell);
    const lib = createMcpHandler(() => buildServer(toolDeps), { legacy: 'stateless', responseMode: 'sse', keepAliveMs: 0, maxRequestBodySize: MCP_MAX_BODY_BYTES });
    const sse = await observe(await lib.fetch(toRequest(c.spec), { authInfo }), true);
    await lib.close();
    const json = await viaLibrary('json', c, 'raw');
    expect(sse.stream).toBe(true);
    expect(JSON.stringify(sse)).not.toBe(JSON.stringify(json));
    expect(json.stream).toBe(false);
  });

  it('what the guard rule keeps out: a tool that emits progress before its result is one JSON body when forced to json, an event stream in auto', async () => {
    const make = (mode: Mode): ReturnType<typeof createMcpHandler> => createMcpHandler(() => {
      const s = new McpServer({ name: 'probe', version: '1' }, { capabilities: { tools: { listChanged: false } } });
      s.registerTool('noisy', { inputSchema: z.object({}) }, async (_args, ctx) => {
        await ctx.mcpReq.notify({ method: 'notifications/progress', params: { progressToken: 'pt-1', progress: 1 } });
        return { content: [{ type: 'text', text: 'done' }] };
      });
      return s;
    }, { legacy: 'stateless', responseMode: mode, keepAliveMs: 0 });
    const spec = rpcSpec('modern', 'tools/call', call('noisy', {}), { progress: true });
    const out: Record<Mode, Observed> = {} as Record<Mode, Observed>;
    for (const mode of MODES) {
      const lib = make(mode);
      out[mode] = await observe(await lib.fetch(toRequest({ ...spec, headers: { ...spec.headers, Accept: 'application/json, text/event-stream' } })), true);
      await lib.close();
    }
    expect(out.json.stream).toBe(false);
    expect(out.auto.stream).toBe(true);
    expect(out.auto.body).not.toBe(out.json.body);
  });

  it('the matrix really exercises the tools (a read, a write, a validation failure and a tool error each reach the expected outcome)', async () => {
    const pick = (name: string): Concrete => all.find((x) => x.cell.name === name && x.era === 'modern' && x.accept === 'application/json' && !x.progress)!;
    const run = async (name: string): Promise<{ text: string; h: Harness }> => {
      const c = pick(name);
      const { h, toolDeps, authInfo } = freshServer(c.cell);
      const lib = createMcpHandler(() => buildServer(toolDeps), { legacy: 'stateless', responseMode: 'auto', keepAliveMs: 0, maxRequestBodySize: MCP_MAX_BODY_BYTES });
      const res = await lib.fetch(toRequest(c.spec), { authInfo });
      const text = await res.text();
      await lib.close();
      return { text, h };
    };
    const read = await run('read tool: mail_list_folders');
    expect(read.h.fake.callsTo('mail', 'listFolders')).toHaveLength(1);
    expect(read.text).toContain('INBOX');
    const write = await run('write tool: contacts_upsert');
    expect(write.h.fake.callsTo('contacts', 'upsert')).toHaveLength(1);
    expect(write.h.state.audit).toHaveLength(1);
    const bad = await run('validation failure: mail_get without id');
    expect(bad.text).toContain('invalid_input');
    expect(bad.h.fake.callsTo('mail', 'get')).toHaveLength(0);
    const err = await run('tool error: service throws busy');
    expect(err.text).toContain('"isError":true');
    expect(err.text).toContain('busy');
  });
});

describe('real handler (src/mcp/handler.ts): auto mode, one JSON body per modern reply, nothing logged through console', () => {
  async function viaHandler(c: Concrete): Promise<Observed & { h: Harness }> {
    const h = harness({ now: () => FIXED_NOW });
    c.cell.setup?.(h);
    const ac = new AbortController();
    const handler = createMcpApiHandler(h.deps, h.scope);
    const res = await handler.fetch(toRequest(c.spec, ac.signal) as Parameters<typeof handler.fetch>[0], h.env, goodCtx() as unknown as ExecutionContext);
    const o = await observe(res, c.cell.exchange !== false);
    ac.abort();
    return { ...o, h };
  }

  it('every modern-era reply is a single JSON body or an empty 202, never an event stream; legacy replies match the forced-json library; nothing reaches console', async () => {
    spyConsole();
    const all = matrix();
    const offenders: string[] = [];
    const tally = { modernJson: 0, modernEmpty: 0, legacyStream: 0, legacyOther: 0, listenStream: 0 };
    for (const c of all) {
      const o = await viaHandler(c);
      if (c.cell.exchange === false) {
        // subscriptions/listen is always an event stream in the library whatever the mode (modern only; legacy answers an error).
        if (c.era === 'modern' && o.status === 200) tally.listenStream += o.stream ? 1 : 0;
        continue;
      }
      if (c.era === 'modern') {
        if (o.stream) { offenders.push(`${label(c)}: event stream`); continue; }
        if (o.body === '') {
          expect(o.status === 202 || o.status >= 400 || o.status === 499, label(c)).toBe(true);
          tally.modernEmpty++;
          continue;
        }
        const text = new TextDecoder().decode(Uint8Array.from(o.body.match(/../g)!.map((x) => parseInt(x, 16))));
        try {
          JSON.parse(text);
          tally.modernJson++;
        } catch {
          offenders.push(`${label(c)}: not one JSON value: ${text.slice(0, 80)}`);
        }
      } else if (o.stream) {
        tally.legacyStream++;
      } else {
        tally.legacyOther++;
      }
    }
    expect(offenders).toEqual([]);
    expect(consoleCalls).toEqual([]);
    expect(tally.modernJson).toBeGreaterThan(100);
    expect(tally.modernEmpty).toBeGreaterThan(0);
    expect(tally.listenStream).toBeGreaterThan(0);
    // The legacy leg is the library's separate stateless transport: it streams a tool answer whatever responseMode says
    // (that is unchanged by this switch; the differential test above pins that both modes give the same bytes there).
    expect(tally.legacyStream).toBeGreaterThan(0);
  }, 600_000);

  it('creating the handler and serving a request logs nothing through console (the library warning is gone)', async () => {
    spyConsole();
    const h = harness({ now: () => FIXED_NOW });
    const handler = createMcpApiHandler(h.deps, h.scope);
    const res = await handler.fetch(toRequest(rpcSpec('modern', 'tools/list', {}, { progress: false })) as Parameters<typeof handler.fetch>[0], h.env, goodCtx() as unknown as ExecutionContext);
    expect(res.status).toBe(200);
    await res.text();
    expect(consoleCalls.filter((l) => l.includes(WARNING))).toEqual([]);
    expect(consoleCalls).toEqual([]);
  });

  it('self-check: the spy sees the warning when the library is given the forced json mode, once per handler created', () => {
    spyConsole();
    const { toolDeps } = freshServer(CELLS[0]!);
    createMcpHandler(() => buildServer(toolDeps), { legacy: 'stateless', responseMode: 'json' });
    createMcpHandler(() => buildServer(toolDeps), { legacy: 'stateless', responseMode: 'json' });
    createMcpHandler(() => buildServer(toolDeps), { legacy: 'stateless', responseMode: 'auto' });
    createMcpHandler(() => buildServer(toolDeps), { legacy: 'stateless' });
    expect(consoleCalls.filter((l) => l.startsWith('warn:') && l.includes(WARNING))).toHaveLength(2);
    expect(consoleCalls).toHaveLength(2);
  });
});
