// buildServer: the only tool-registration entry (DESIGN §5.1, §7; SEC-16).
import { createMcpHandler } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import type { Family } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { __setServicesFactoryForTest } from '../../../src/app';
import type { AppDeps } from '../../../src/core/context';
import { buildServer, SERVER_INSTRUCTIONS, type ToolDeps } from '../../../src/mcp/server';
import { createServices } from '../../../src/services/registry';
import { createFakeServices } from '../../fakes/fake-services';
import { createTestDeps } from '../../fakes/test-deps';
import { ALL_TOOLS, callTool, errorOf, harness, listTools, modernRequest, post, readRpc, resetSeam, type ToolResult } from './helpers';

afterEach(resetSeam);

/** The iCloud families (the linked work-account families are covered in tools-linked.test.ts). */
type IcloudFamily = Exclude<Family, 'm365.mail.read' | 'gmail.mail.read'>;
const FAMILY_TOOLS: Record<IcloudFamily, string[]> = {
  'mail.read': ['mail_list_folders', 'mail_search', 'mail_get', 'mail_get_attachment'],
  'mail.write': ['mail_update', 'mail_draft'],
  'mail.send': ['mail_send'],
  'calendar.read': ['calendar_list_calendars', 'calendar_list_events', 'calendar_get_event'],
  'calendar.write': ['calendar_create_event', 'calendar_update_event', 'calendar_delete_event', 'calendar_respond'],
  'contacts.read': ['contacts_search', 'contacts_get'],
  'contacts.write': ['contacts_upsert', 'contacts_delete'],
};
const FLAG: Record<IcloudFamily, keyof Env> = {
  'mail.read': 'CAP_MAIL_READ', 'mail.write': 'CAP_MAIL_WRITE', 'mail.send': 'CAP_MAIL_SEND',
  'calendar.read': 'CAP_CALENDAR_READ', 'calendar.write': 'CAP_CALENDAR_WRITE',
  'contacts.read': 'CAP_CONTACTS_READ', 'contacts.write': 'CAP_CONTACTS_WRITE',
};
const FAMILIES = Object.keys(FAMILY_TOOLS) as IcloudFamily[];

/** §7 table: [title, readOnly, destructive, idempotent, openWorld]. */
const CATALOG: Record<string, [string, boolean, boolean, boolean, boolean]> = {
  account_info: ['Account and bridge status', true, false, true, false],
  mail_list_folders: ['List mail folders', true, false, true, false],
  mail_search: ['Search mail', true, false, true, false],
  mail_get: ['Read an email', true, false, true, false],
  mail_get_attachment: ['Read an email attachment', true, false, true, false],
  mail_update: ['Flag, move or remove emails', false, false, true, false],
  mail_draft: ['Save an email draft', false, false, false, false],
  mail_send: ['Send an email (or draft if not allowlisted)', false, true, false, true],
  calendar_list_calendars: ['List calendars', true, false, true, false],
  calendar_list_events: ['List calendar events', true, false, true, false],
  calendar_get_event: ['Get a calendar event', true, false, true, false],
  calendar_create_event: ['Create a calendar event', false, false, false, true],
  calendar_update_event: ['Update a calendar event', false, true, false, true],
  calendar_delete_event: ['Delete a calendar event', false, true, false, true],
  calendar_respond: ['Respond to an invitation', false, false, false, true],
  contacts_search: ['Search contacts', true, false, true, false],
  contacts_get: ['Get a contact', true, false, true, false],
  contacts_upsert: ['Create or update a contact', false, true, false, false],
  contacts_delete: ['Delete a contact', false, true, false, false],
};

function envFor(on: ReadonlySet<Family>): Partial<Env> {
  const e: Partial<Env> = {};
  for (const f of FAMILIES) e[FLAG[f]] = (on.has(f) ? 'true' : 'false') as never;
  return e;
}

function expected(on: ReadonlySet<Family>): string[] {
  return ['account_info', ...FAMILIES.filter((f) => on.has(f)).flatMap((f) => FAMILY_TOOLS[f])].sort();
}

describe('tools/list', () => {
  it('all families on: exactly the 19 tools, each with a title, description, annotations and a strict object schema', async () => {
    const h = harness();
    const tools = await listTools(h);
    expect(tools.map((t) => t.name).sort()).toEqual([...ALL_TOOLS].sort());
    for (const t of tools) {
      const [title, readOnly, destructive, idempotent, openWorld] = CATALOG[t.name]!;
      expect(t.name).toMatch(/^[a-z][a-z_]{0,63}$/);
      expect(t.title).toBe(title);
      expect(t.description?.length).toBeGreaterThan(20);
      expect(t.annotations).toEqual({ readOnlyHint: readOnly, destructiveHint: destructive, idempotentHint: idempotent, openWorldHint: openWorld });
      expect(t.inputSchema.type).toBe('object');
      expect(t.inputSchema.additionalProperties).toBe(false);
    }
  });

  it('advertises idempotencyKey exactly on the write tools', async () => {
    const h = harness();
    for (const t of await listTools(h)) {
      const isWrite = !CATALOG[t.name]![1];
      expect(Object.keys(t.inputSchema.properties ?? {}).includes('idempotencyKey')).toBe(isWrite);
    }
  });

  it('all 128 flag combinations list exactly account_info plus the effective families\' tools (SEC-16)', async () => {
    for (let mask = 0; mask < 128; mask++) {
      const on = new Set(FAMILIES.filter((_, i) => (mask & (1 << i)) !== 0));
      const h = harness({ env: envFor(on) });
      const names = (await listTools(h)).map((t) => t.name).sort();
      expect(names, `mask ${mask}`).toEqual(expected(on));
      resetSeam();
    }
  });

  it('each write family off on its own removes only its tools', async () => {
    for (const f of ['mail.write', 'mail.send', 'calendar.write', 'contacts.write'] as IcloudFamily[]) {
      const on = new Set(FAMILIES.filter((x) => x !== f));
      const h = harness({ env: envFor(on) });
      const names = (await listTools(h)).map((t) => t.name);
      for (const tool of FAMILY_TOOLS[f]) expect(names).not.toContain(tool);
      expect(names).toHaveLength(19 - FAMILY_TOOLS[f].length);
      resetSeam();
    }
  });

  it('missing prerequisites make families ineffective even when switched on', async () => {
    const noPw = harness({ env: { APPLE_APP_PASSWORD: undefined } });
    expect((await listTools(noPw)).map((t) => t.name)).toEqual(['account_info']);
    resetSeam();
    const noDav = harness({ env: { DAV_USERNAME: undefined } });
    const names = (await listTools(noDav)).map((t) => t.name);
    expect(names.some((n) => n.startsWith('calendar_') || n.startsWith('contacts_'))).toBe(false);
    expect(names).toContain('mail_send');
  });

  it('a service that is unavailable hides its families even when they are effective', async () => {
    for (const g of ['mail', 'calendar', 'contacts'] as const) {
      const h = harness({ unavailable: [g] });
      const names = (await listTools(h)).map((t) => t.name);
      expect(names.some((n) => n.startsWith(`${g}_`))).toBe(false);
      expect(names).toContain('account_info');
      resetSeam();
    }
  });

  it('a malformed flag value counts as off', async () => {
    const h = harness({ env: { CAP_MAIL_SEND: 'TRUE', CAP_CONTACTS_WRITE: '1' } });
    const names = (await listTools(h)).map((t) => t.name);
    expect(names).not.toContain('mail_send');
    expect(names).not.toContain('contacts_upsert');
  });
});

describe('calling a tool that is not listed', () => {
  it('a disabled tool gets the SDK unknown-tool error and the service is never called (SEC-16)', async () => {
    const h = harness({ env: { CAP_MAIL_SEND: 'false' } });
    const { body, headers } = modernRequest('tools/call', { name: 'mail_send', arguments: { to: ['friend@example.org'], subject: 's', body: 'b' } });
    const res = await post(h, body, { headers });
    const msg = await readRpc(h, res);
    const isToolError = (msg.result as ToolResult | undefined)?.isError === true;
    expect(msg.error !== undefined || isToolError).toBe(true);
    if (msg.error !== undefined) expect((msg.error as { code: number }).code).toBe(-32602);
    expect(h.fake.callsTo('mail', 'send')).toHaveLength(0);
  });
});

describe('fail closed at call time', () => {
  it('a service that disappears after listing → disabled', async () => {
    const t = createTestDeps();
    const fake = createFakeServices();
    let calls = 0;
    const toolDeps: ToolDeps = {
      deps: t.deps, scope: t.scope, nonce: 'abcdEFGH',
      services: () => (calls++ === 0 ? fake.services() : fake.services(['mail'])),
    };
    const handler = createMcpHandler(() => buildServer(toolDeps), { legacy: 'stateless', responseMode: 'json' });
    const res = await handler.fetch(new Request('https://bridge.test/mcp', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'mail_list_folders', arguments: {} } }),
    }));
    const msg = await readRpc(null, res);
    expect(errorOf(msg.result as ToolResult).code).toBe('disabled');
    expect(fake.calls).toHaveLength(0);
  });

  it('a services factory that throws lists only account_info and logs the error class only', async () => {
    const t = createTestDeps();
    const toolDeps: ToolDeps = {
      deps: t.deps, scope: t.scope, nonce: 'abcdEFGH',
      services: () => { throw new Error('secret upstream detail'); },
    };
    const server = buildServer(toolDeps);
    const handler = createMcpHandler(() => server, { legacy: 'stateless', responseMode: 'json' });
    const res = await handler.fetch(new Request('https://bridge.test/mcp', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    }));
    const msg = await readRpc(null, res);
    expect((msg.result as { tools: { name: string }[] }).tools.map((x) => x.name)).toEqual(['account_info']);
    expect(t.logs.join('\n')).not.toContain('secret upstream detail');
    expect(t.records().some((r) => r.event === 'internal_error' && r.errName === 'Error')).toBe(true);
  });
});

describe('server identity', () => {
  it('initialize returns the name, version and the §7 instructions', async () => {
    const h = harness();
    const res = await post(h, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'c', version: '1' } } });
    const msg = await readRpc(h, res);
    const r = msg.result as { serverInfo: { name: string; version: string }; instructions: string; capabilities: Record<string, unknown> };
    expect(r.serverInfo).toMatchObject({ name: 'icloud-mcp-bridge', version: '0.1.0' });
    expect(r.instructions).toBe(SERVER_INSTRUCTIONS);
    expect(r.capabilities.tools).toBeDefined();
    expect(r.capabilities.prompts).toBeUndefined();
    expect(r.capabilities.resources).toBeUndefined();
  });

  it('rejects tool arguments with more than 2000 elements (maxToolInputElements)', async () => {
    const h = harness();
    const r = await callTool(h, 'mail_update', { ids: Array.from({ length: 2100 }, () => 'x') });
    expect(r.isError).toBe(true);
    expect(h.fake.calls).toHaveLength(0);
  });
});

describe('service groups are independent (one failing constructor hides only its own tools)', () => {
  /** Deps whose `egress` getter throws: the DAV-backed constructors (calendar, contacts) read it at construction. */
  function brokenDavDeps(): { t: ReturnType<typeof createTestDeps>; deps: AppDeps } {
    const t = createTestDeps();
    const deps = Object.create(t.deps, { egress: { get: () => { throw new TypeError('secret constructor detail'); } } }) as AppDeps;
    return { t, deps };
  }

  it('createServices: the failing groups are null, the others are built; each failure is logged with a reason code', () => {
    const { t, deps } = brokenDavDeps();
    const s = createServices(deps, t.sctx);
    expect(s.mail).not.toBeNull();
    expect(s.calendar).toBeNull();
    expect(s.contacts).toBeNull();
    const reasons = t.records().filter((r) => r.event === 'internal_error').map((r) => [r.reason, r.errName]);
    expect(reasons).toEqual([['service_unavailable_calendar', 'TypeError'], ['service_unavailable_contacts', 'TypeError']]);
    expect(t.logs.join('\n')).not.toContain('secret constructor detail');
  });

  it('tools/list keeps the healthy families and drops only the broken ones', async () => {
    const { t, deps } = brokenDavDeps();
    let built: ReturnType<typeof createServices> | undefined;
    const toolDeps: ToolDeps = { deps: t.deps, scope: t.scope, nonce: 'abcdEFGH', services: () => (built ??= createServices(deps, t.sctx)) };
    const handler = createMcpHandler(() => buildServer(toolDeps), { legacy: 'stateless', responseMode: 'json' });
    const res = await handler.fetch(new Request('https://bridge.test/mcp', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    }));
    const msg = await readRpc(null, res);
    const names = (msg.result as { tools: { name: string }[] }).tools.map((x) => x.name);
    expect(names).toEqual(['account_info', ...FAMILY_TOOLS['mail.read'], ...FAMILY_TOOLS['mail.write'], ...FAMILY_TOOLS['mail.send']]);
  });

  it('the test seam still replaces createServices wholesale', () => {
    const fake = createFakeServices();
    const s = fake.services();
    __setServicesFactoryForTest(() => s);
    const t = createTestDeps();
    expect(createServices(t.deps, t.sctx)).toBe(s);
    __setServicesFactoryForTest(null);
  });
});

describe('the audit write without an account (SEC-96 plumbing: every write today is icloud\'s)', () => {
  it('stores exactly what it stored before: the storage call gets the five pre-SEC-96 fields and no `account` key', async () => {
    const h = harness();
    errorOf(await callTool(h, 'mail_update', { ids: [] }));
    const ok = await callTool(h, 'mail_send', { to: ['friend@example.org'], subject: 's', body: 'b' });
    expect(ok.isError).not.toBe(true);
    const cid = h.scope.correlationId;
    const want = [
      { cid, tool: 'mail_update', outcome: 'invalid_input', targets: [], decision: null },
      { cid, tool: 'mail_send', outcome: 'ok', targets: ['<22222222-3333-4444-5555-666666666666@icloud.com>'], decision: 'send' },
    ];
    const passed = h.state.calls.filter((c) => c.method === 'recordAudit').map((c) => c.args);
    expect(passed.map((a) => a.length)).toEqual([1, 1]);
    const rows = passed.map((a) => a[0] as Record<string, unknown>);
    expect(rows).toStrictEqual(want);
    for (const r of rows) {
      expect(Reflect.ownKeys(r)).toEqual(['cid', 'tool', 'outcome', 'targets', 'decision']);
      expect(Object.hasOwn(r, 'account')).toBe(false);
    }
    expect(JSON.stringify(rows[1])).toBe(`{"cid":${JSON.stringify(cid)},"tool":"mail_send","outcome":"ok",`
      + '"targets":["<22222222-3333-4444-5555-666666666666@icloud.com>"],"decision":"send"}');
    // And the stored rows are today's: no account.
    expect(h.state.audit.map((a) => Reflect.ownKeys(a))).toEqual([
      ['at', 'cid', 'tool', 'outcome', 'targets', 'decision'], ['at', 'cid', 'tool', 'outcome', 'targets', 'decision'],
    ]);
  });
});
