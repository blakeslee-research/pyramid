// Shared harness for the MCP-layer suites: drives the real handler (createMcpApiHandler → SDK → buildServer → tools)
// with fake entries injected through the gateway/tools.ts entry seam, a FakeState and a capturing logger.
import { expect } from 'vitest';
import { __setEntriesForTest } from '../../../src/gateway/tools';
import type { Env } from '../../../src/core/env';
import { createMcpApiHandler } from '../../../src/mcp/handler';
import { ENVELOPE_KEY } from '../../../src/mcp/render';
import { withSettings } from '../../../src/core/config';
import type { AccountSwitches, PanelAccount } from '../../../src/settings/doc';
import { resetSettingsCache } from '../../../src/settings/store';
import { createFakeEntries, type EntryGroup, type FakeEntries } from '../../fakes/fake-entries';
import { GMAIL_ADDRESS, LINKED_ENV, M365_ADDRESS } from '../../fakes/fake-linked';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';
import { panelAccount, panelApps, panelDoc, panelSnapshot } from '../config/helpers';

export const CLIENT_ID = 'client-own-1';
export const MODERN = '2026-07-28';
export const LEGACY = '2025-06-18';

export interface Harness extends TestDeps {
  fake: FakeEntries;
  /** Every response body text seen by `post`/`call` (for the canary check). */
  bodies: string[];
}

export interface HarnessOptions {
  env?: Partial<Env>;
  /** Entry groups the factory returns as null even when their families are effective. */
  unavailable?: EntryGroup[];
  /** When false, scope.control is left unset so the handler loads it from state. */
  presetControl?: boolean;
  now?: () => number;
}

/** Builds deps + fake entries and installs the entry seam (removed again after each test). */
export function harness(o: HarnessOptions = {}): Harness {
  const t = createTestDeps({ env: o.env ?? {}, ...(o.now ? { now: o.now } : {}) });
  t.state.oauthClientId = CLIENT_ID;
  if (o.presetControl !== false) {
    t.scope.control = {
      killSwitch: false, circuit: { open: false, consecutiveFailures: 0, openedAt: null }, oauthClientId: CLIENT_ID,
      hasCredentials: true, connectArmedUntil: null,
    };
  }
  const fake = createFakeEntries();
  const base = fake.factory();
  const unavailable = o.unavailable ?? [];
  __setEntriesForTest((deps, sctx) => {
    const s = base(deps, sctx);
    for (const g of unavailable) s[g] = null;
    return s;
  });
  return { ...t, fake, bodies: [] };
}

/** Call from each suite's afterEach: removes the entry seam (and the settings store's per-isolate head cache). */
export function resetSeam(): void {
  __setEntriesForTest(null);
  resetSettingsCache();
}

/** The switches of the work accounts before S2 (read-only), the default of linkedHarness. */
export const WORK_READ_ONLY: Readonly<Partial<PanelAccount>> = Object.freeze({ ops: { read: true, write: false, send: false }, readOnly: true });

export interface LinkedHarnessOptions extends HarnessOptions {
  /** The Microsoft account `m365`'s switches over WORK_READ_ONLY. */
  m365?: Partial<PanelAccount>;
  /** The Google account `gmail`'s switches over WORK_READ_ONLY. */
  gmail?: Partial<PanelAccount>;
  /** The stored iCloud switches section (absent: the deployment's). */
  icloud?: AccountSwitches;
}

/**
 * Run 2 S2: a harness with the two work accounts `m365` (Microsoft app `ms`) and `gmail` (Google app `google`) DECLARED
 * through stored settings, as the panel does (the M365_* / GMAIL_* variables configure nothing any more): the document is
 * stored, so the handler's per-request loadSettings reads it, and the Config is overlaid with it too. Read-only switches
 * by default, as the work accounts were before S2; each account's login hint is its fixture address (account_info's
 * `address`). The fake entries serve every account of a provider (its group fake), as before.
 */
export async function linkedHarness(o: LinkedHarnessOptions = {}): Promise<Harness> {
  resetSettingsCache();
  const h = harness({ ...o, env: { ...LINKED_ENV, ...(o.env ?? {}) } });
  const accounts = [
    panelAccount('m365', 'ms', { loginHint: M365_ADDRESS, ...WORK_READ_ONLY, ...(o.m365 ?? {}) }),
    panelAccount('gmail', 'google', { loginHint: GMAIL_ADDRESS, ...WORK_READ_ONLY, ...(o.gmail ?? {}) }),
  ];
  const doc = panelDoc({ apps: await panelApps(), accounts, ...(o.icloud !== undefined ? { icloud: o.icloud } : {}) });
  const head = await h.state.settingsGet(-1);
  await h.state.settingsApply(head.rev, JSON.stringify(doc), 'seed', null);
  h.deps.cfg = withSettings(h.deps.cfg, panelSnapshot(doc));
  return h;
}

export interface AuthCtx { props?: unknown; auth?: unknown }

export function goodCtx(over: Partial<{ scope: string[]; clientId: string; props: unknown }> = {}): AuthCtx {
  return {
    props: over.props ?? { v: 1, grantedAt: 1 },
    auth: {
      token: 'tok-abc', audience: 'https://bridge.test/mcp', expiresAt: Math.floor(Date.now() / 1000) + 900,
      scope: over.scope ?? ['mcp'], userId: 'owner', clientId: over.clientId ?? CLIENT_ID,
    },
  };
}

export interface PostOptions {
  method?: string;
  headers?: Record<string, string>;
  ctx?: AuthCtx;
  url?: string;
  rawBody?: BodyInit | null;
}

/** Sends one HTTP request to a fresh handler (as the provider would). */
export async function post(h: Harness, body: unknown, o: PostOptions = {}): Promise<Response> {
  const method = o.method ?? 'POST';
  const headers = new Headers({ 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', ...(o.headers ?? {}) });
  const init: RequestInit = { method, headers };
  if (method !== 'GET' && method !== 'HEAD') {
    init.body = o.rawBody !== undefined ? o.rawBody : JSON.stringify(body);
  }
  const req = new Request(o.url ?? 'https://bridge.test/mcp', init);
  const handler = createMcpApiHandler(h.deps, h.scope);
  const ctx = (o.ctx ?? goodCtx()) as unknown as ExecutionContext;
  return handler.fetch(req as Parameters<typeof handler.fetch>[0], h.env, ctx);
}

let nextId = 1;

/** A 2026-07-28 request: `_meta` envelope plus MCP-Protocol-Version / Mcp-Method / Mcp-Name headers. */
export function modernRequest(method: string, params: Record<string, unknown> = {}, o: { headers?: boolean } = {}): { body: unknown; headers: Record<string, string> } {
  const body = {
    jsonrpc: '2.0', id: nextId++, method,
    params: {
      ...params,
      _meta: {
        'io.modelcontextprotocol/protocolVersion': MODERN,
        'io.modelcontextprotocol/clientCapabilities': {},
        'io.modelcontextprotocol/clientInfo': { name: 'test-client', version: '1' },
      },
    },
  };
  const headers: Record<string, string> = {};
  if (o.headers !== false) {
    headers['MCP-Protocol-Version'] = MODERN;
    headers['Mcp-Method'] = method;
    const name = method === 'tools/call' ? params.name : undefined;
    if (typeof name === 'string') headers['Mcp-Name'] = name;
  }
  return { body, headers };
}

/** Parses a JSON or single-event SSE response body into the JSON-RPC message. */
export async function readRpc(h: Harness | null, res: Response): Promise<Record<string, unknown>> {
  const raw = await res.text();
  h?.bodies.push(raw);
  const json = res.headers.get('content-type')?.includes('text/event-stream')
    ? raw.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5)).pop() ?? ''
    : raw;
  return JSON.parse(json) as Record<string, unknown>;
}

/** Calls a tool through the full handler with a modern request; returns the CallToolResult. */
export async function callTool(h: Harness, name: string, args: unknown): Promise<ToolResult> {
  const { body, headers } = modernRequest('tools/call', { name, arguments: args });
  const res = await post(h, body, { headers });
  expect(res.status).toBe(200);
  const msg = await readRpc(h, res);
  if (msg.error !== undefined) throw new Error(`JSON-RPC error: ${JSON.stringify(msg.error)}`);
  return msg.result as ToolResult;
}

export interface ToolResult { content: { type: string; text: string }[]; isError?: boolean; [k: string]: unknown }

/** The single text block of a result. */
export function textOf(r: ToolResult): string {
  expect(r.content).toHaveLength(1);
  expect(r.content[0]!.type).toBe('text');
  return r.content[0]!.text;
}

/** Unwraps an enveloped success result and checks the envelope shape. */
export function enveloped(r: ToolResult): { nonce: string; result: any; doc: any } {
  expect(r.isError).not.toBe(true);
  const doc = JSON.parse(textOf(r));
  expect(Object.keys(doc)[0]).toBe(ENVELOPE_KEY);
  const nonce = doc[ENVELOPE_KEY] as string;
  expect(nonce).toMatch(/^[A-Za-z0-9_-]{8}$/);
  expect(doc.notice).toContain(nonce);
  return { nonce, result: doc.result, doc };
}

/** Unwraps an error result. */
export function errorOf(r: ToolResult): { code: string; message: string; retryable: boolean; correlationId: string; [k: string]: unknown } {
  expect(r.isError).toBe(true);
  const doc = JSON.parse(textOf(r));
  expect(Object.keys(doc)).toEqual(['error']);
  return doc.error;
}

/** Lists tools through the full handler (modern request). */
export async function listTools(h: Harness): Promise<{ name: string; title?: string; description?: string; annotations?: Record<string, boolean>; inputSchema: any }[]> {
  const { body, headers } = modernRequest('tools/list');
  const res = await post(h, body, { headers });
  expect(res.status).toBe(200);
  const msg = await readRpc(h, res);
  return (msg.result as { tools: never[] }).tools;
}

/** Asserts the canary password appears in no response body and no log line. */
export function expectNoCanary(h: Harness): void {
  for (const b of h.bodies) expect(b).not.toContain(TEST_PASSWORD);
  for (const l of h.logs) expect(l).not.toContain(TEST_PASSWORD);
}

export const ALL_TOOLS = [
  'account_info', 'accounts_list',
  'mail_list_folders', 'mail_search', 'mail_get', 'mail_get_attachment', 'mail_update', 'mail_draft', 'mail_send',
  'calendar_list_calendars', 'calendar_list_events', 'calendar_get_event', 'calendar_create_event', 'calendar_update_event',
  'calendar_delete_event', 'calendar_respond',
  'contacts_search', 'contacts_get', 'contacts_upsert', 'contacts_delete',
] as const;

/**
 * D6b: the second-format id a client holds for a first-format iCloud id (m1./k1./e1./c1.), written from the grammar of
 * plan §1 (not the product encoder): `m1.<P>` → `m2.icloud.<b64url(P)>`; `k1./e1./c1.<P>` → `k2./e2./c2.icloud.<P>`.
 */
export function v2Of(v1: string): string {
  const m = /^(m|k|e|c)1\.(.*)$/s.exec(v1);
  if (m === null) throw new Error(`v2Of: not a first-format iCloud id: ${v1.slice(0, 20)}`);
  const [, kind, payload] = m as unknown as [string, string, string];
  if (kind !== 'm') return `${kind}2.icloud.${payload}`;
  const b = new TextEncoder().encode(payload);
  let bin = '';
  for (const x of b) bin += String.fromCharCode(x);
  return `m2.icloud.${btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')}`;
}

/** Writes name their account (Δ5): today's write arguments with `account: 'icloud'`. */
export const ICLOUD = { account: 'icloud' } as const;
