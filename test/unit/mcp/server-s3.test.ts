// buildServer and the handler with the owner's tool settings (deploy S3): the snapshots per customisation through the real
// library (tools/list, initialize, tools/call), the old-name answer, and hidden tools.
//  - with no `tools` section, or with an empty one, tools/list and the instructions are S2's byte for byte;
//  - per customisation: the exact listing (names, titles, descriptions), the instructions and the old-name answer;
//  - an old name is never in any tools/list; the per-request registration of an old name does not leak into a later
//    request (through the real handler and stored settings);
//  - a hidden built-in gets the library's unknown-tool answer and its service is never called; a preset on it works;
//  - a renamed tool whose current name is hidden or unavailable answers like any unknown tool (no tool_renamed);
//  - the tool_call line keeps `tool: <base>` and adds `called` only when the name differs;
//  - B-1: a name that is a member of Object.prototype (as a rename, a preset or a former name) is left out and logged, so
//    the server still starts, lists and answers on both protocol paths; B-7: a usable spec with no surface entry is logged;
//  - the old name of a tool or preset whose base has become unavailable is the library's unknown-tool answer.
import { createMcpHandler } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { toolSurface } from '../../../src/gateway/surface';
import { calledNameOf } from '../../../src/mcp/handler';
import { buildServer, isReservedToolName, SERVER_INSTRUCTIONS, type ToolDeps } from '../../../src/mcp/server';
import {
  parseToolsItems, toolsViewOf, type BuiltinOverride, type BuiltinToolName, type PresetDef, type ToolsItems, type ToolsView,
} from '../../../src/settings/tools-doc';
import { resetSettingsCache } from '../../../src/settings/store';
import { ALL_TOOLS, errorOf, harness, ICLOUD, LEGACY, modernRequest, post, readRpc, resetSeam, type Harness, type ToolResult } from './helpers';

afterEach(() => resetSeam());

function viewOf(items: { builtin?: Partial<Record<BuiltinToolName, BuiltinOverride>>; presets?: Record<string, PresetDef> }): ToolsView {
  const parsed = parseToolsItems({ builtin: items.builtin ?? {}, presets: items.presets ?? {} });
  if (parsed === null) throw new Error('fixture: the tools items do not parse');
  return toolsViewOf(parsed);
}

type Listed = { name: string; title?: string; description?: string; annotations?: Record<string, boolean>; inputSchema: any };
type Msg = Record<string, unknown>;

const tdOf = (h: Harness, view: ToolsView | null | undefined, extra: Partial<ToolDeps> = {}): ToolDeps => ({
  deps: h.deps, scope: h.scope, nonce: 'abcdEFGH', ...(view !== undefined ? { surface: toolSurface(view) } : {}), ...extra,
});

/** One JSON-RPC request through the library and buildServer (one server per request, as the handler does). */
async function rpc(td: ToolDeps, method: string, params: Record<string, unknown>): Promise<Msg> {
  const handler = createMcpHandler(() => buildServer(td), { legacy: 'stateless', responseMode: 'auto' });
  const res = await handler.fetch(new Request('https://bridge.test/mcp', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  }));
  return readRpc(null, res);
}

async function list(td: ToolDeps): Promise<Listed[]> {
  return ((await rpc(td, 'tools/list', {})).result as { tools: Listed[] }).tools;
}

/** A tools/call as the handler makes it: ToolDeps.calledName is the called name. */
async function call(h: Harness, view: ToolsView | null, name: string, args: unknown): Promise<Msg> {
  return rpc(tdOf(h, view, { calledName: name }), 'tools/call', { name, arguments: args });
}

async function instructions(td: ToolDeps): Promise<string> {
  const m = await rpc(td, 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'c', version: '1' } });
  return (m.result as { instructions: string }).instructions;
}

/** The library's unknown-tool answer (a JSON-RPC error -32602, or a tool error result naming the tool as not found). */
function unknownTool(m: Msg): boolean {
  if (m.error !== undefined) return (m.error as { code: number }).code === -32602;
  const r = m.result as ToolResult | undefined;
  return r?.isError === true && /not found/i.test(r.content[0]?.text ?? '') && !(r.content[0]?.text ?? '').includes('tool_renamed');
}

const renamedAnswer = (m: Msg): Record<string, unknown> => errorOf(m.result as ToolResult);
const SEND = { ...ICLOUD, to: ['friend@example.org'], subject: 'Hi', body: 'Hello' };
const ACCOUNTANT = 'friend@example.org';

describe('no tools section, or an empty one: byte-identical to S2', () => {
  it('tools/list without a surface, with the identity surface and with an empty section are the same bytes; the instructions are SERVER_INSTRUCTIONS', async () => {
    const h = harness();
    const a = JSON.stringify(await list(tdOf(h, undefined)));
    expect(JSON.stringify(await list(tdOf(h, null)))).toBe(a);
    expect(JSON.stringify(await list(tdOf(h, viewOf({}))))).toBe(a);
    expect(JSON.parse(a).map((t: Listed) => t.name)).toEqual([...ALL_TOOLS]);
    expect(await instructions(tdOf(h, undefined))).toBe(SERVER_INSTRUCTIONS);
    expect(await instructions(tdOf(h, null))).toBe(SERVER_INSTRUCTIONS);
    expect(await instructions(tdOf(h, viewOf({})))).toBe(SERVER_INSTRUCTIONS);
  });

  it('a tools/call with no tools section: the same result and the same log line as S2 (no `called` field)', async () => {
    const h = harness();
    const m = await call(h, null, 'mail_send', SEND);
    expect((m.result as ToolResult).isError).not.toBe(true);
    const line = h.records().find((r) => r.event === 'tool_call')!;
    expect(line.tool).toBe('mail_send');
    expect('called' in line).toBe(false);
    expect(h.state.audit.map((r) => r.tool)).toEqual(['mail_send']);
  });

  it('calledNameOf reads only a single tools/call body with a string name', () => {
    expect(calledNameOf({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'x_tool' } })).toBe('x_tool');
    expect(calledNameOf({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { name: 'x_tool' } })).toBeUndefined();
    expect(calledNameOf([{ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'x_tool' } }])).toBeUndefined();
    expect(calledNameOf({ method: 'tools/call', params: { name: 7 } })).toBeUndefined();
    expect(calledNameOf({ method: 'tools/call' })).toBeUndefined();
    expect(calledNameOf(undefined)).toBeUndefined();
  });
});

// ----- the snapshots per customisation -----

interface Case {
  readonly name: string;
  readonly items: { builtin?: Partial<Record<BuiltinToolName, BuiltinOverride>>; presets?: Record<string, PresetDef> };
  /** The listed names (S2's order, then presets by name). */
  readonly names: readonly string[];
  /** Old names and what a call of each answers: the current name (tool_renamed) or null (the library's unknown tool). */
  readonly old: Readonly<Record<string, string | null>>;
  /** Expected instructions (default: SERVER_INSTRUCTIONS). */
  readonly instructions?: string;
}

const without = (...n: string[]): string[] => ALL_TOOLS.filter((x) => !n.includes(x));
const swap = (from: string, to: string): string[] => ALL_TOOLS.map((x) => (x === from ? to : x));
const sub = (s: string, from: string, to: string): string => s.replace(new RegExp(`(?<![a-z0-9_])${from}(?![a-z0-9_])`, 'g'), to);

const ACCOUNTANT_PRESET: PresetDef = { base: 'mail_send', description: 'Send an email to the accountant.', fixed: { to: [ACCOUNTANT] }, blocked: ['cc', 'bcc'] };

const CASES: readonly Case[] = [
  { name: 'rename a core tool', items: { builtin: { account_info: { name: 'bridge_status' } } }, names: swap('account_info', 'bridge_status'),
    old: { account_info: 'bridge_status' }, instructions: sub(SERVER_INSTRUCTIONS, 'account_info', 'bridge_status') },
  { name: 'rename a category tool', items: { builtin: { mail_search: { name: 'find_mail' } } }, names: swap('mail_search', 'find_mail'),
    old: { mail_search: 'find_mail' }, instructions: sub(SERVER_INSTRUCTIONS, 'mail_search', 'find_mail') },
  { name: 're-describe', items: { builtin: { mail_draft: { description: 'Draft replies for me.' } } }, names: [...ALL_TOOLS], old: {} },
  { name: 'hide', items: { builtin: { mail_send: { hidden: true } } }, names: without('mail_send'), old: { mail_send: null } },
  { name: 'hide plus preset', items: { builtin: { mail_send: { hidden: true } }, presets: { send_to_accountant: ACCOUNTANT_PRESET } },
    names: [...without('mail_send'), 'send_to_accountant'], old: { mail_send: null } },
  { name: 'a preset of each targeting kind and a blocked key', items: { presets: {
    search_work: { base: 'mail_search', description: 'Search with tags.', fixed: { tags: ['personal'] }, blocked: ['includeSnippets'] },
    read_short: { base: 'mail_get', description: 'Read briefly.', fixed: { maxChars: 2000 }, blocked: [] },
    draft_icloud: { base: 'mail_draft', description: 'Draft in iCloud.', fixed: { account: 'icloud' }, blocked: ['forwardId'] },
  } }, names: [...ALL_TOOLS, 'draft_icloud', 'read_short', 'search_work'], old: {} },
  { name: 'rename mail_get: mail_get_attachment spared', items: { builtin: { mail_get: { name: 'read_email' } } }, names: swap('mail_get', 'read_email'),
    old: { mail_get: 'read_email', read_email_attachment: null }, instructions: sub(SERVER_INSTRUCTIONS, 'mail_get', 'read_email') },
  { name: 'renamed and hidden: not substituted, the old name is unknown', items: { builtin: { mail_get: { name: 'read_email', hidden: true } } },
    names: without('mail_get'), old: { mail_get: null, read_email: null } },
  { name: 'former names', items: { builtin: { mail_search: { name: 'find_mail', formerNames: ['search_mail'] } },
    presets: { mail_accountant: { ...ACCOUNTANT_PRESET, formerNames: ['old_accountant'] } } },
  names: [...swap('mail_search', 'find_mail'), 'mail_accountant'], old: { mail_search: 'find_mail', search_mail: 'find_mail', old_accountant: 'mail_accountant' },
  instructions: sub(SERVER_INSTRUCTIONS, 'mail_search', 'find_mail') },
];

describe('the snapshots per customisation: listing, instructions and the old-name answer', () => {
  for (const c of CASES) {
    it(c.name, async () => {
      const h = harness();
      const view = viewOf(c.items);
      const tools = await list(tdOf(h, view));
      expect(tools.map((t) => t.name)).toEqual(c.names);
      const s = toolSurface(view);
      // Every listed entry is the surface's entry, as previewed.
      for (const t of tools) {
        const e = s.byName(t.name)!;
        expect([t.title, t.description], t.name).toEqual([e.title, e.description]);
      }
      expect(await instructions(tdOf(h, view))).toBe(c.instructions ?? SERVER_INSTRUCTIONS);
      // No old name is ever listed, whatever the request.
      for (const old of Object.keys(c.old)) expect(tools.map((t) => t.name)).not.toContain(old);
      for (const [old, current] of Object.entries(c.old)) {
        const before = h.fake.calls.length;
        const m = await call(h, view, old, {});
        if (current === null) {
          expect(unknownTool(m), `${old}: ${JSON.stringify(m)}`).toBe(true);
        } else {
          expect(renamedAnswer(m), old).toMatchObject({
            code: 'not_found', reason: 'tool_renamed',
            hint: `This tool is now called ${current}. Start a new conversation so the current tool list is read.`,
          });
        }
        expect(h.fake.calls.length, old).toBe(before);
      }
    });
  }

  it('a renamed tool works under its new name; the line keeps tool: <base> and adds called; the audit column is <base>/<called>', async () => {
    const h = harness();
    const view = viewOf({ builtin: { mail_send: { name: 'send_mail' } } });
    const m = await call(h, view, 'send_mail', SEND);
    expect((m.result as ToolResult).isError).not.toBe(true);
    expect(h.fake.callsTo('mail', 'send')).toHaveLength(1);
    const line = h.records().find((r) => r.event === 'tool_call')!;
    expect([line.tool, line.called, line.code]).toEqual(['mail_send', 'send_mail', 'ok']);
    expect(h.state.audit.map((r) => [r.tool, r.decision])).toEqual([['mail_send/send_mail', 'send']]);
    // A renamed account_info still renders as account_info (plain, not enveloped).
    const r = await call(h, viewOf({ builtin: { account_info: { name: 'bridge_status' } } }), 'bridge_status', {});
    const text = (r.result as ToolResult).content[0]!.text;
    expect(Object.keys(JSON.parse(text))).toEqual(['result']);
  });

  it('the old-name answer is logged as the base, with `called` only when the old name is not the base\'s default name', async () => {
    const h = harness();
    const view = viewOf({ builtin: { mail_search: { name: 'find_mail', formerNames: ['search_mail'] } } });
    await call(h, view, 'mail_search', { accounts: ['icloud'] });
    await call(h, view, 'search_mail', { accounts: ['icloud'] });
    const lines = h.records().filter((r) => r.event === 'tool_call');
    expect(lines.map((r) => [r.tool, r.called ?? null, r.code])).toEqual([['mail_search', null, 'not_found'], ['mail_search', 'search_mail', 'not_found']]);
    expect(h.fake.calls).toEqual([]);
  });
});

describe('hidden tools (SEC-16 kept): not listed, not callable, the service never called; a preset on a hidden base works', () => {
  it('a hidden mail_send gets the library\'s unknown-tool answer and reaches nothing; its preset sends with the fixed recipient', async () => {
    const h = harness();
    const view = viewOf({ builtin: { mail_send: { hidden: true } }, presets: { send_to_accountant: ACCOUNTANT_PRESET } });
    expect(unknownTool(await call(h, view, 'mail_send', SEND))).toBe(true);
    expect(h.fake.callsTo('mail', 'send')).toHaveLength(0);
    expect(h.state.audit).toEqual([]);
    const m = await call(h, view, 'send_to_accountant', { account: 'icloud', subject: 'Hi', body: 'Hello' });
    expect((m.result as ToolResult).isError).not.toBe(true);
    expect(h.fake.callsTo('mail', 'send')).toHaveLength(1);
    expect((h.fake.callsTo('mail', 'send')[0]!.args[0] as { to: string[] }).to).toEqual([ACCOUNTANT]);
  });

  it('every built-in hidden (the fail-closed view): tools/list is empty and every built-in is unknown', async () => {
    const h = harness();
    const all: Partial<Record<BuiltinToolName, BuiltinOverride>> = {};
    for (const n of ALL_TOOLS) all[n] = { hidden: true };
    const view = viewOf({ builtin: all });
    expect(await list(tdOf(h, view))).toEqual([]);
    for (const n of ALL_TOOLS) expect(unknownTool(await call(h, view, n, {})), n).toBe(true);
    expect(h.fake.calls).toEqual([]);
  });

  it('a preset whose base is unavailable is not listed (CAP_MAIL_SEND off), and calling it is the unknown-tool answer', async () => {
    const h = harness({ env: { CAP_MAIL_SEND: 'false' } });
    const view = viewOf({ presets: { send_to_accountant: ACCOUNTANT_PRESET } });
    expect((await list(tdOf(h, view))).map((t) => t.name)).not.toContain('send_to_accountant');
    expect(unknownTool(await call(h, view, 'send_to_accountant', { account: 'icloud', subject: 's', body: 'b' }))).toBe(true);
  });

  it('the old name of a renamed tool or a preset whose base has become unavailable is the library\'s unknown-tool answer', async () => {
    const h = harness({ env: { CAP_MAIL_SEND: 'false' } });
    const view = viewOf({
      builtin: { mail_send: { name: 'send_mail', formerNames: ['post_mail'] } },
      presets: { send_to_accountant: { ...ACCOUNTANT_PRESET, formerNames: ['old_accountant'] } },
    });
    const names = (await list(tdOf(h, view))).map((t) => t.name);
    expect(names).not.toContain('send_mail');
    expect(names).not.toContain('send_to_accountant');
    for (const old of ['mail_send', 'post_mail', 'old_accountant', 'send_mail', 'send_to_accountant']) {
      const m = await call(h, view, old, { account: 'icloud', subject: 's', body: 'b' });
      expect(unknownTool(m), `${old}: ${JSON.stringify(m)}`).toBe(true);
    }
    expect(h.fake.calls).toEqual([]);
    expect(h.state.audit).toEqual([]);
  });

  it('a preset whose fixed account or tags leave no target is not listed', async () => {
    const h = harness();
    const view = viewOf({ presets: {
      draft_elsewhere: { base: 'mail_draft', description: 'Draft elsewhere.', fixed: { account: 'nowhere' }, blocked: [] },
      search_no_tag: { base: 'mail_search', description: 'Search a missing tag.', fixed: { tags: ['no-such-tag'] }, blocked: [] },
      search_icloud: { base: 'mail_search', description: 'Search iCloud.', fixed: { accounts: ['icloud'] }, blocked: [] },
    } });
    const names = (await list(tdOf(h, view))).map((t) => t.name);
    expect(names).toContain('search_icloud');
    expect(names).not.toContain('draft_elsewhere');
    expect(names).not.toContain('search_no_tag');
  });
});

// ----- B-1: a name the library cannot hold (a member of Object.prototype) never takes the endpoint down -----

describe('B-1: a stored name that is a member of Object.prototype is left out and logged, never thrown', () => {
  /**
   * A tools view built BY HAND (the settings refuse such names; this is what a stored bad name would give if they did not):
   * null-prototype maps as toolsViewOf makes them, nothing validated.
   */
  function rawView(builtin: Record<string, BuiltinOverride>, presets: Record<string, PresetDef>): ToolsView {
    const b = Object.create(null) as Record<string, BuiltinOverride>;
    for (const k of Object.keys(builtin)) b[k] = builtin[k]!;
    const p = Object.create(null) as Record<string, PresetDef>;
    for (const k of Object.keys(presets)) Object.defineProperty(p, k, { value: presets[k], enumerable: true });
    return Object.freeze({ builtin: b, presets: p, failClosed: false }) as unknown as ToolsView;
  }

  const BAD = rawView(
    {
      account_info: { name: 'propertyIsEnumerable' },           // a rename of a core tool
      mail_get: { name: 'toString' },                           // a rename of a category tool
      mail_search: { name: 'find_mail', formerNames: ['hasOwnProperty'] },   // a former name
    },
    {
      constructor: { base: 'mail_search' as const, description: 'Search iCloud.', fixed: { accounts: ['icloud'] }, blocked: [] },   // a preset
      search_icloud: { base: 'mail_search', description: 'Search iCloud.', fixed: { accounts: ['icloud'] }, blocked: [], formerNames: ['valueOf'] },
    },
  );
  const RESERVED = ['propertyIsEnumerable', 'toString', 'hasOwnProperty', 'constructor', 'valueOf'];

  type Era = 'modern' | 'legacy';
  let id = 7000;
  async function eraRpc(td: ToolDeps, era: Era, method: string, params: Record<string, unknown>): Promise<{ status: number; msg: Msg }> {
    const { body, headers } = era === 'modern'
      ? modernRequest(method, params)
      : { body: { jsonrpc: '2.0', id: id++, method, params }, headers: (method === 'initialize' ? {} : { 'MCP-Protocol-Version': LEGACY }) as Record<string, string> };
    const handler = createMcpHandler(() => buildServer(td), { legacy: 'stateless', responseMode: 'auto' });
    const res = await handler.fetch(new Request('https://bridge.test/mcp', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', ...headers },
      body: JSON.stringify(body),
    }));
    return { status: res.status, msg: await readRpc(null, res) };
  }

  const reservedLines = (h: Harness): Record<string, unknown>[] => h.records().filter((r) => r.reason === 'tool_name_reserved');

  for (const era of ['modern', 'legacy'] as const) {
    it(`${era} path: the server starts, lists every other tool and answers a call; the bad names are absent and logged by base only`, async () => {
      const h = harness();
      const surface = toolSurface(BAD);
      // By construction the surface publishes the bad names (as a rename, a preset and former names).
      expect(surface.byName('toString')?.base).toBe('mail_get');
      expect(surface.byName('constructor')?.kind).toBe('preset');
      expect(surface.retired('hasOwnProperty')).toBe('find_mail');
      const td = (calledName?: string): ToolDeps => ({ deps: h.deps, scope: h.scope, nonce: 'abcdEFGH', surface, ...(calledName !== undefined ? { calledName } : {}) });

      // The server's first answer: initialize (legacy) or server/discover (modern).
      const first = era === 'legacy'
        ? await eraRpc(td(), era, 'initialize', { protocolVersion: LEGACY, capabilities: {}, clientInfo: { name: 'c', version: '1' } })
        : await eraRpc(td(), era, 'server/discover', {});
      expect(first.status, JSON.stringify(first.msg)).toBe(200);
      expect(first.msg.error, JSON.stringify(first.msg)).toBeUndefined();

      const listed = await eraRpc(td(), era, 'tools/list', {});
      expect(listed.msg.error, JSON.stringify(listed.msg)).toBeUndefined();
      const names = (listed.msg.result as { tools: Listed[] }).tools.map((t) => t.name);
      for (const n of RESERVED) expect(names, n).not.toContain(n);
      expect(names).toEqual([...ALL_TOOLS.filter((n) => n !== 'account_info' && n !== 'mail_get').map((n) => (n === 'mail_search' ? 'find_mail' : n)), 'search_icloud']);

      // Another tool still answers, through its preset and by its own name.
      const ok = await eraRpc(td('find_mail'), era, 'tools/call', { name: 'find_mail', arguments: { accounts: ['icloud'] } });
      expect((ok.msg.result as ToolResult).isError, JSON.stringify(ok.msg)).not.toBe(true);
      const viaPreset = await eraRpc(td('search_icloud'), era, 'tools/call', { name: 'search_icloud', arguments: {} });
      expect((viaPreset.msg.result as ToolResult).isError, JSON.stringify(viaPreset.msg)).not.toBe(true);
      expect(h.fake.callsTo('mail', 'search')).toHaveLength(2);

      // A call naming a bad name (a former name, a preset, a rename) is answered without success and reaches nothing.
      for (const bad of RESERVED) {
        const before = h.fake.calls.length;
        const m = await eraRpc(td(bad), era, 'tools/call', { name: bad, arguments: {} });
        const r = m.msg.result as ToolResult | undefined;
        expect(r !== undefined && r.isError !== true, `${bad}: ${JSON.stringify(m.msg)}`).toBe(false);
        expect(h.fake.calls.length, bad).toBe(before);
      }

      // Logged with the fixed reason and the BASE's name only, never the stored name.
      const lines = reservedLines(h);
      expect(lines.length).toBeGreaterThan(0);
      expect(new Set(lines.map((l) => l.tool))).toEqual(new Set(['account_info', 'mail_get', 'mail_search']));
      for (const l of lines) expect(l.event).toBe('internal_error');
      for (const n of RESERVED) expect(JSON.stringify(lines), n).not.toContain(n);
    });
  }

  it('isReservedToolName: Object.prototype members (and __proto__) are reserved; ordinary names are not', () => {
    for (const n of ['constructor', 'toString', '__proto__', 'hasOwnProperty', 'valueOf', '__defineGetter__']) expect(isReservedToolName(n), n).toBe(true);
    for (const n of ['mail_send', 'find_mail', 'constructor_tool', 'tostring']) expect(isReservedToolName(n), n).toBe(false);
  });

  it('no customisation: no tool_name_reserved line', async () => {
    const h = harness();
    await list(tdOf(h, null));
    expect(reservedLines(h)).toEqual([]);
  });
});

// ----- B-7: a usable spec the surface has no entry for is logged -----

describe('B-7: a usable category spec with no surface entry is logged once per request', () => {
  it('a surface without mail_get: not listed, and one tool_catalog_missing line naming it; the identity surface logs none', async () => {
    const h = harness();
    await list(tdOf(h, null));
    expect(h.records().filter((r) => r.reason === 'tool_catalog_missing')).toEqual([]);
    const id = toolSurface(null);
    const without: ReturnType<typeof toolSurface> = { ...id, entries: id.entries.filter((e) => e.base !== 'mail_get') };
    const names = (await list({ deps: h.deps, scope: h.scope, nonce: 'abcdEFGH', surface: without })).map((t) => t.name);
    expect(names).not.toContain('mail_get');
    const lines = h.records().filter((r) => r.reason === 'tool_catalog_missing');
    expect(lines.map((l) => [l.event, l.tool])).toEqual([['internal_error', 'mail_get']]);
  });
});

describe('through the real handler and stored settings: the old name never leaks into a later request', () => {
  async function storeTools(h: Harness, items: ToolsItems | Record<string, unknown>): Promise<void> {
    const head = await h.state.settingsGet(-1);
    await h.state.settingsApply(head.rev, JSON.stringify({ v: 1, sections: { tools: { minReader: 1, items } } }), 'seed', null);
    resetSettingsCache();
  }

  async function postCall(h: Harness, name: string, args: unknown): Promise<Msg> {
    const { body, headers } = modernRequest('tools/call', { name, arguments: args });
    return readRpc(h, await post(h, body, { headers }));
  }

  async function postList(h: Harness): Promise<string[]> {
    const { body, headers } = modernRequest('tools/list');
    return ((await readRpc(h, await post(h, body, { headers }))).result as { tools: Listed[] }).tools.map((t) => t.name);
  }

  it('rename stored: the old name answers tool_renamed, the next tools/list does not hold it, the new name works', async () => {
    const h = harness();
    await storeTools(h, { builtin: { mail_send: { name: 'send_mail' } }, presets: {} });
    const old = await postCall(h, 'mail_send', SEND);
    expect(errorOf(old.result as ToolResult)).toMatchObject({ code: 'not_found', reason: 'tool_renamed' });
    const names = await postList(h);
    expect(names).toEqual(swap('mail_send', 'send_mail'));
    expect(names).not.toContain('mail_send');
    const ok = await postCall(h, 'send_mail', SEND);
    expect((ok.result as ToolResult).isError).not.toBe(true);
    expect(h.fake.callsTo('mail', 'send')).toHaveLength(1);
  });

  it('a stored tools section adds no storage call to a request: the same state calls as with no section', async () => {
    const plain = harness();
    await postList(plain);
    const n0 = plain.state.calls.length;
    await postList(plain);
    const baseline = plain.state.calls.slice(n0).map((c) => c.method);
    resetSeam();
    const custom = harness();
    await storeTools(custom, { builtin: { mail_send: { name: 'send_mail' } }, presets: {} });
    await postList(custom);
    const n1 = custom.state.calls.length;
    await postList(custom);
    expect(custom.state.calls.slice(n1).map((c) => c.method)).toEqual(baseline);
  });

  it('a stored tools section adds no storage call to a tools/call either, and a call under its default name writes the same audit row', async () => {
    // Integrator (S3 part 2): the tools/list test above, for a call. Both worlds are warmed by one call first (the first
    // request reads the settings cold); the second call's storage calls are compared, their audit rows without the cid.
    const callOf = async (h: Harness): Promise<{ methods: string[]; audit: unknown[] }> => {
      await postCall(h, 'mail_send', SEND);
      const n = h.state.calls.length;
      const a = h.state.audit.length;
      const m = await postCall(h, 'mail_send', SEND);
      expect((m.result as ToolResult).isError).not.toBe(true);
      return { methods: h.state.calls.slice(n).map((c) => c.method), audit: h.state.audit.slice(a).map((r) => ({ ...r, cid: '', at: 0 })) };
    };
    const plain = await callOf(harness());
    expect(plain.methods).toContain('recordAudit');
    resetSeam();
    const custom = harness();
    await storeTools(custom, {
      builtin: { mail_search: { name: 'find_mail' }, mail_get: { description: 'Read one email.' } },
      presets: { send_to_accountant: { base: 'mail_send', description: 'Send to the accountant.', fixed: { to: [ACCOUNTANT] }, blocked: ['cc', 'bcc'] } },
    });
    const got = await callOf(custom);
    expect(got.methods).toEqual(plain.methods);
    expect(JSON.stringify(got.audit)).toBe(JSON.stringify(plain.audit));
    expect((got.audit[0] as { tool: string }).tool).toBe('mail_send');
  });

  it('hidden stored: the hidden tool is refused and never reaches its service', async () => {
    const h = harness();
    await storeTools(h, { builtin: { mail_send: { hidden: true } }, presets: {} });
    const m = await postCall(h, 'mail_send', SEND);
    expect(unknownTool(m)).toBe(true);
    expect(h.fake.callsTo('mail', 'send')).toHaveLength(0);
    expect(await postList(h)).toEqual(without('mail_send'));
  });

  it('an unreadable stored tools section fails closed: no tool is listed', async () => {
    const h = harness();
    await storeTools(h, { builtin: { mail_send: { hidden: false } }, presets: {} });
    expect(await postList(h)).toEqual([]);
  });

  // S3 integrator (part 1): both protocol paths through the real handler. The modern path (2026-07-28 `_meta` envelope and
  // headers) and the legacy path (a plain 2025-06-18 request): a hidden tool answers exactly what the library answers for a
  // name no code defines (same status, same content type, same message with only the name differing), and the old-name
  // answer, its non-leaking registration and the new name work on both.
  type Era = 'modern' | 'legacy';
  const ERAS: readonly Era[] = ['modern', 'legacy'];
  let legacyId = 9000;
  function requestOf(era: Era, method: string, params: Record<string, unknown>): { body: unknown; headers: Record<string, string> } {
    if (era === 'modern') return modernRequest(method, params);
    return { body: { jsonrpc: '2.0', id: legacyId++, method, params }, headers: { 'MCP-Protocol-Version': LEGACY } };
  }
  async function exchange(h: Harness, era: Era, method: string, params: Record<string, unknown>): Promise<{ status: number; type: string | null; msg: Msg }> {
    const { body, headers } = requestOf(era, method, params);
    const res = await post(h, body, { headers });
    const status = res.status;
    const type = res.headers.get('content-type');
    const msg = await readRpc(h, res);
    delete msg.id;
    return { status, type, msg };
  }

  for (const era of ERAS) {
    it(`${era} path: a hidden tool answers exactly the library's unknown-tool answer, and reaches nothing`, async () => {
      const plain = harness();
      const never = await exchange(plain, era, 'tools/call', { name: 'no_such_tool', arguments: SEND });
      // The library's own answer for a name no code defines (the S2 behaviour, unchanged by S3).
      expect(unknownTool(never.msg), JSON.stringify(never.msg)).toBe(true);
      resetSeam();
      const h = harness();
      await storeTools(h, { builtin: { mail_send: { hidden: true } }, presets: {} });
      const hidden = await exchange(h, era, 'tools/call', { name: 'mail_send', arguments: SEND });
      expect([hidden.status, hidden.type]).toEqual([never.status, never.type]);
      expect(JSON.stringify(hidden.msg)).toBe(JSON.stringify(never.msg).split('no_such_tool').join('mail_send'));
      expect(JSON.stringify(hidden.msg)).not.toContain('tool_renamed');
      expect(h.fake.callsTo('mail', 'send')).toHaveLength(0);
      expect(h.state.audit).toEqual([]);
    });

    it(`${era} path: the old name answers tool_renamed naming the new one, a later tools/list does not hold it, the new name works`, async () => {
      const h = harness();
      await storeTools(h, { builtin: { mail_send: { name: 'send_mail' } }, presets: {} });
      const old = await exchange(h, era, 'tools/call', { name: 'mail_send', arguments: SEND });
      expect(old.status).toBe(200);
      expect(errorOf(old.msg.result as ToolResult)).toMatchObject({
        code: 'not_found', reason: 'tool_renamed',
        hint: 'This tool is now called send_mail. Start a new conversation so the current tool list is read.',
      });
      expect(h.fake.callsTo('mail', 'send')).toHaveLength(0);
      const listed = await exchange(h, era, 'tools/list', {});
      const names = (listed.msg.result as { tools: Listed[] }).tools.map((t) => t.name);
      expect(names).toEqual(swap('mail_send', 'send_mail'));
      const ok = await exchange(h, era, 'tools/call', { name: 'send_mail', arguments: SEND });
      expect((ok.msg.result as ToolResult).isError).not.toBe(true);
      expect(h.fake.callsTo('mail', 'send')).toHaveLength(1);
      // A name that was never a tool is still the library's unknown-tool answer (the retired name is registered only for its own call).
      expect(unknownTool((await exchange(h, era, 'tools/call', { name: 'no_such_tool', arguments: {} })).msg)).toBe(true);
    });
  }
});
