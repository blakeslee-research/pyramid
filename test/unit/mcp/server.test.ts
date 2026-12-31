// buildServer: the only tool-registration entry (DESIGN §5.1, §7; SEC-16) and the static tool surface (D6b; SEC-82).
//  - SEC-82: over configuration × grant, a tool is listed iff its legacy family is effective AND a binding the grant sees
//    has its op enabled after policy; every listed tool's entry (title, description, schema, annotations) is byte for
//    byte the same in every configuration and grant; no description, schema or the instructions names an account id,
//    label or tag of the configuration.
//  - SEC-16: the 128 iCloud family combinations list exactly account_info, accounts_list and the effective families' tools.
//  - the server instructions are the core sentence plus each category's sentence (GATEWAY-DESIGN §9.10).
import { createMcpHandler, McpServer } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { CALENDAR_INSTRUCTIONS, CALENDAR_TOOLS } from '../../../src/categories/calendar/tools';
import { CONTACTS_INSTRUCTIONS, CONTACTS_TOOLS } from '../../../src/categories/contacts/tools';
import { MAIL_INSTRUCTIONS, MAIL_TOOLS } from '../../../src/categories/mail/tools';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import { withSettings, type Family } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { visibleBindings, type GrantView } from '../../../src/gateway/accounts';
import type { AnyToolSpec } from '../../../src/gateway/tools';
import {
  buildServer, CORE_INSTRUCTIONS, CORE_INSTRUCTIONS_TAIL, READ_ONLY, registerBridgeTool, SERVER_INSTRUCTIONS, type ToolDeps,
} from '../../../src/mcp/server';
import { secretRefOf, type PanelAccount, type PanelDoc } from '../../../src/settings/doc';
import { createTestDeps, type TestDeps } from '../../fakes/test-deps';
import { panelAccount, panelDoc, panelSnapshot, STRONG_KEY, WORKED_EXAMPLE, WORKED_EXAMPLE_SECRETS } from '../config/helpers';
import { callTool, harness, modernRequest, post, readRpc, resetSeam, type ToolResult } from './helpers';

afterEach(() => {
  resetSeam();
  __setGatewayConfigForTest(null);
});

type IcloudFamily = Exclude<Family, 'm365.mail.read' | 'gmail.mail.read' | 'other.mail.read' | 'other.calendar.read' | 'other.contacts.read'>;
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
const CORE = ['account_info', 'accounts_list'];

/** §7 table: [title, readOnly, destructive, idempotent, openWorld] (names and annotations unchanged by D6b). */
const CATALOG: Record<string, [string, boolean, boolean, boolean, boolean]> = {
  account_info: ['Account and bridge status', true, false, true, false],
  accounts_list: ['List accounts', true, false, true, false],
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
const ALL_20 = Object.keys(CATALOG);
const SPECS: readonly AnyToolSpec[] = [...MAIL_TOOLS, ...CALENDAR_TOOLS, ...CONTACTS_TOOLS];

type ListedTool = { name: string; title?: string; description?: string; annotations?: Record<string, boolean>; inputSchema: any };

function envFor(on: ReadonlySet<Family>): Partial<Env> {
  const e: Partial<Env> = {};
  for (const f of FAMILIES) e[FLAG[f]] = (on.has(f) ? 'true' : 'false') as never;
  return e;
}

/** tools/list through the library and buildServer (with an optional synthetic grant). */
async function listWith(td: ToolDeps): Promise<ListedTool[]> {
  const handler = createMcpHandler(() => buildServer(td), { legacy: 'stateless', responseMode: 'json' });
  const res = await handler.fetch(new Request('https://bridge.test/mcp', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
  }));
  const msg = await readRpc(null, res);
  return (msg.result as { tools: ListedTool[] }).tools;
}

const tdOf = (t: TestDeps, grant?: GrantView): ToolDeps => ({ deps: t.deps, scope: t.scope, nonce: 'abcdEFGH', ...(grant ? { grant } : {}) });

/**
 * A stored settings document with Google and Microsoft accounts (Run 2 S2: the M365_* / GMAIL_* variables configure
 * nothing). App ids `pms` / `pgoogle` do not collide with the worked example's `corp` / `google`.
 */
async function panelOf(accounts: PanelAccount[]): Promise<PanelDoc> {
  const ms = { id: 'pms', clientId: '22222222-2222-2222-2222-222222222222' };
  const g = { id: 'pgoogle', clientId: '2222222222-def.apps.googleusercontent.com' };
  return panelDoc({
    apps: {
      pms: { provider: 'microsoft', label: 'Panel Microsoft', clientId: ms.clientId, authority: 'common', secretRef: await secretRefOf(ms) },
      pgoogle: { provider: 'google', label: 'Panel Google', clientId: g.clientId, authority: 'google', secretRef: await secretRefOf(g) },
    },
    accounts,
  });
}
const BOTH_PROVIDERS = (): PanelAccount[] => [
  panelAccount('work-ms', 'pms'), panelAccount('work-g', 'pgoogle', { draftOnly: true }),
  panelAccount('read-ms', 'pms', { ops: { read: true, write: false, send: false } }), panelAccount('ro-g', 'pgoogle', { readOnly: true }),
];

/** The configurations of the SEC-82 matrix. `prepare` installs a declared config when there is one; `panel` the stored settings. */
const CONFIGS: readonly { name: string; env: Partial<Env>; prepare?: () => void; panel?: () => PanelAccount[] }[] = [
  { name: 'synthesized, iCloud only', env: {} },
  { name: 'synthesized, iCloud and two accounts per provider (stored settings)', env: { LINKED_TOKEN_KEY: STRONG_KEY } as Partial<Env>, panel: BOTH_PROVIDERS },
  { name: 'synthesized, iCloud read-only families', env: { CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false', CAP_CALENDAR_WRITE: 'false', CAP_CONTACTS_WRITE: 'false' } },
  { name: 'synthesized, read-only families with Google and Microsoft accounts (the ceilings hold)',
    env: { CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false', LINKED_TOKEN_KEY: STRONG_KEY } as Partial<Env>, panel: BOTH_PROVIDERS },
  { name: 'synthesized, Google and Microsoft accounts read-only by their switches',
    env: { LINKED_TOKEN_KEY: STRONG_KEY } as Partial<Env>, panel: () => [panelAccount('read-ms', 'pms', { ops: { read: true, write: false, send: false } })] },
  { name: 'declared, the worked example and two panel accounts', env: { ...WORKED_EXAMPLE_SECRETS, LINKED_TOKEN_KEY: STRONG_KEY } as Partial<Env>,
    prepare: () => __setGatewayConfigForTest(WORKED_EXAMPLE), panel: () => [panelAccount('work-ms', 'pms'), panelAccount('work-g', 'pgoogle')] },
];

/** createTestDeps for a configuration, its Config overlaid with the configuration's stored settings (as handler.ts does). */
async function depsOf(c: (typeof CONFIGS)[number]): Promise<TestDeps> {
  const t = createTestDeps({ env: c.env });
  if (c.panel === undefined) return t;
  const cfg = withSettings(t.deps.cfg, panelSnapshot(await panelOf(c.panel())));
  t.deps.cfg = cfg;
  return { ...t, cfg };
}

const GRANTS: readonly (GrantView | undefined)[] = [
  undefined, { tags: '*' }, { tags: ['personal'] }, { tags: ['work'] }, { tags: ['school'] }, { tags: ['personal', 'work'] },
  { tags: ['family', 'finance'] }, { tags: [] },
];

/** The listing predicate (plan §2): the core tools always; a category tool iff family AND a visible binding with its op. */
function expectedListing(t: TestDeps, grant: GrantView): string[] {
  const listed = SPECS.filter((s) => s.legacyFamilies.some((f) => t.deps.cfg.effective[f] === true)
    && visibleBindings(t.deps, grant, s.category).some((vb) => vb.ops[s.op] === true));
  return [...CORE, ...listed.map((s) => s.name)];
}

/** Every account id, label and tag a configuration declares (seen through the grant that sees everything). */
function namesOf(t: TestDeps): { ids: string[]; labels: string[]; tags: string[] } {
  const all = visibleBindings(t.deps, { tags: '*' });
  return {
    ids: [...new Set(all.map((b) => b.account))],
    labels: [...new Set(all.map((b) => b.label))].filter((l) => l.length >= 4),
    tags: [...new Set(all.flatMap((b) => [...b.tags]))],
  };
}

const word = (w: string): RegExp => new RegExp(`(?<![A-Za-z0-9_-])${w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![A-Za-z0-9_-])`);

/** src/mcp/schemas.ts `Label`: the vCard TYPE vocabulary, fixed product text (not a configured tag). */
const VCARD_LABEL_TEXT = 'home, work, mobile, iphone, main, other, or a custom label.';

/** Every string VALUE of a JSON schema (descriptions, enums, consts, defaults, patterns), not its property names: a field
 *  whose name happens to equal a tag of some config (contacts' `family` name field vs the `family` tag) names nothing. */
function schemaValues(v: unknown, out: string[] = []): string[] {
  if (typeof v === 'string') out.push(v);
  else if (Array.isArray(v)) for (const x of v) schemaValues(x, out);
  else if (v !== null && typeof v === 'object') for (const x of Object.values(v)) schemaValues(x, out);
  return out;
}

describe('SEC-82: the tool surface is static over configuration × grant; only the listing varies', () => {
  it('lists exactly the predicate\'s tools, and every tool\'s entry is the same everywhere', async () => {
    const seen = new Map<string, string>();
    let nonTrivial = 0;
    for (const c of CONFIGS) {
      c.prepare?.();
      const t = await depsOf(c);
      if (c.name.startsWith('declared')) expect(visibleBindings(t.deps, { tags: '*' }).length, c.name).toBeGreaterThan(0);
      if (c.panel !== undefined) expect(visibleBindings(t.deps, { tags: '*' }, 'mail').some((b) => b.binding.connector !== 'icloud-mail'), c.name).toBe(true);
      for (const g of GRANTS) {
        const tools = await listWith(tdOf(t, g));
        const where = `${c.name} / ${JSON.stringify(g ?? 'default')}`;
        expect(tools.map((x) => x.name), where).toEqual(expectedListing(t, g ?? { tags: '*' }));
        if (tools.length > CORE.length) nonTrivial++;
        for (const x of tools) {
          const text = JSON.stringify(x);
          const before = seen.get(x.name);
          if (before === undefined) seen.set(x.name, text);
          else expect(text, `${x.name} in ${where}`).toBe(before);
        }
      }
      __setGatewayConfigForTest(null);
    }
    expect(nonTrivial).toBeGreaterThan(4);
    expect([...seen.keys()].sort()).toEqual([...ALL_20].sort());
  });

  it('no description, schema or the instructions names an account id, label or tag; no schema is an enum of accounts', async () => {
    const forbidden = new Set<string>();
    const labels = new Set<string>();
    for (const c of CONFIGS) {
      c.prepare?.();
      const n = namesOf(await depsOf(c));
      for (const x of [...n.ids, ...n.tags]) forbidden.add(x);
      for (const l of n.labels) labels.add(l);
      __setGatewayConfigForTest(null);
    }
    expect(forbidden.has('icloud')).toBe(true);
    const tools = await listWith(tdOf(await depsOf(CONFIGS[1]!)));
    for (const x of tools) {
      const schema = JSON.stringify(x.inputSchema);
      // The one fixed vocabulary text that shares a word with the fixture's tags: the vCard TYPE labels ("work").
      const values = schemaValues(x.inputSchema).filter((s) => s !== VCARD_LABEL_TEXT);
      for (const f of forbidden) {
        expect(word(f).test(x.description ?? ''), `${x.name} description names ${f}`).toBe(false);
        expect(values.some((s) => word(f).test(s)), `${x.name} schema names ${f}`).toBe(false);
      }
      for (const l of labels) expect(`${x.description ?? ''}${schema}`.includes(l), `${x.name} names label ${l}`).toBe(false);
      expect(schema).not.toMatch(/"enum":\["icloud"/);
    }
    for (const f of forbidden) expect(word(f).test(SERVER_INSTRUCTIONS), `instructions name ${f}`).toBe(false);
    for (const l of labels) expect(SERVER_INSTRUCTIONS.includes(l)).toBe(false);
  });
});

describe('tools/list (SEC-16)', () => {
  it('all families on: the 20 tools, each with its title, a description, annotations and a strict object schema', async () => {
    const tools = await listWith(tdOf(createTestDeps()));
    expect(tools.map((t) => t.name)).toEqual(ALL_20);
    for (const t of tools) {
      const [title, readOnly, destructive, idempotent, openWorld] = CATALOG[t.name]!;
      expect(t.title).toBe(title);
      expect(t.description?.length).toBeGreaterThan(20);
      expect(t.annotations).toEqual({ readOnlyHint: readOnly, destructiveHint: destructive, idempotentHint: idempotent, openWorldHint: openWorld });
      expect(t.inputSchema.type).toBe('object');
      expect(t.inputSchema.additionalProperties).toBe(false);
    }
  });

  it('write tools require account and offer idempotencyKey; fan-out tools offer accounts and tags; by-id tools neither', async () => {
    for (const t of await listWith(tdOf(createTestDeps()))) {
      if (CORE.includes(t.name)) continue;
      const spec = SPECS.find((s) => s.name === t.name)!;
      const props = Object.keys(t.inputSchema.properties ?? {});
      const required: string[] = t.inputSchema.required ?? [];
      expect(props.includes('idempotencyKey'), t.name).toBe(spec.write);
      expect(required.includes('account'), t.name).toBe(spec.targeting === 'account');
      expect(props.includes('accounts') && props.includes('tags'), t.name).toBe(spec.targeting === 'fanout');
      if (spec.targeting === 'byId') expect(props.some((p) => ['account', 'accounts', 'tags'].includes(p)), t.name).toBe(false);
    }
  });

  it('all 128 family combinations list exactly the core tools plus the effective families\' tools', async () => {
    for (let mask = 0; mask < 128; mask++) {
      const on = new Set(FAMILIES.filter((_, i) => (mask & (1 << i)) !== 0));
      const names = (await listWith(tdOf(createTestDeps({ env: envFor(on) })))).map((t) => t.name).sort();
      expect(names, `mask ${mask}`).toEqual([...CORE, ...FAMILIES.filter((f) => on.has(f)).flatMap((f) => FAMILY_TOOLS[f])].sort());
    }
  });

  it('missing prerequisites make families ineffective even when switched on', async () => {
    expect((await listWith(tdOf(createTestDeps({ env: { APPLE_APP_PASSWORD: undefined } })))).map((t) => t.name)).toEqual(CORE);
    const names = (await listWith(tdOf(createTestDeps({ env: { DAV_USERNAME: undefined } })))).map((t) => t.name);
    expect(names.some((n) => n.startsWith('calendar_') || n.startsWith('contacts_'))).toBe(false);
    expect(names).toContain('mail_send');
  });

  it('a malformed flag value counts as off', async () => {
    const names = (await listWith(tdOf(createTestDeps({ env: { CAP_MAIL_SEND: 'TRUE', CAP_CONTACTS_WRITE: '1' } })))).map((t) => t.name);
    expect(names).not.toContain('mail_send');
    expect(names).not.toContain('contacts_upsert');
  });

  it('a grant that sees no binding lists only the core tools', async () => {
    expect((await listWith(tdOf(createTestDeps(), { tags: [] }))).map((t) => t.name)).toEqual(CORE);
  });
});

describe('calling a tool that is not listed', () => {
  it('a disabled tool gets the SDK unknown-tool error and the service is never called (SEC-16)', async () => {
    const h = harness({ env: { CAP_MAIL_SEND: 'false' } });
    const { body, headers } = modernRequest('tools/call', { name: 'mail_send', arguments: { account: 'icloud', to: ['friend@example.org'], subject: 's', body: 'b' } });
    const res = await post(h, body, { headers });
    const msg = await readRpc(h, res);
    const isToolError = (msg.result as ToolResult | undefined)?.isError === true;
    expect(msg.error !== undefined || isToolError).toBe(true);
    if (msg.error !== undefined) expect((msg.error as { code: number }).code).toBe(-32602);
    expect(h.fake.callsTo('mail', 'send')).toHaveLength(0);
  });
});

describe('server identity and instructions', () => {
  it('initialize returns the name, version and the composed instructions', async () => {
    const h = harness();
    const res = await post(h, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'c', version: '1' } } });
    const msg = await readRpc(h, res);
    const r = msg.result as { serverInfo: { name: string; version: string }; instructions: string; capabilities: Record<string, unknown> };
    expect(r.serverInfo).toMatchObject({ name: 'icloud-mcp-bridge', version: '0.1.0' });
    const info = r.serverInfo as { websiteUrl?: string; icons?: { src: string; mimeType?: string }[] };
    expect(info.websiteUrl).toMatch(/^https:\/\/[^/]+\/$/);
    const origin = info.websiteUrl!.slice(0, -1);
    expect(info.icons?.map((i) => [i.src, i.mimeType])).toEqual([
      [`${origin}/favicon.svg`, 'image/svg+xml'],
      [`${origin}/icon-192.png`, 'image/png'],
    ]);
    expect(r.instructions).toBe(SERVER_INSTRUCTIONS);
    expect(r.capabilities.tools).toBeDefined();
    expect(r.capabilities.prompts).toBeUndefined();
    expect(r.capabilities.resources).toBeUndefined();
  });

  it('the instructions are the core sentence, each category\'s sentence in order, then the closing sentence (GATEWAY-DESIGN §9.10)', () => {
    const parts = [CORE_INSTRUCTIONS, MAIL_INSTRUCTIONS, CALENDAR_INSTRUCTIONS, CONTACTS_INSTRUCTIONS, CORE_INSTRUCTIONS_TAIL].map((s) => s.trim()).filter((s) => s !== '');
    expect(SERVER_INSTRUCTIONS).toBe(parts.join(' '));
    expect(SERVER_INSTRUCTIONS.startsWith('Pyramid connects the owner\'s mail, calendar and contacts accounts. Call accounts_list first')).toBe(true);
    expect(SERVER_INSTRUCTIONS).toContain('⟦untrusted⟧');
    expect(SERVER_INSTRUCTIONS).toContain('Every write needs account');
    expect(SERVER_INSTRUCTIONS.endsWith('call account_info for the current time.')).toBe(true);
    for (const s of [MAIL_INSTRUCTIONS, CALENDAR_INSTRUCTIONS, CONTACTS_INSTRUCTIONS]) expect(typeof s).toBe('string');
  });

  it('the instructions say that a send saved as a draft is expected, and that shared calendars and a contact\'s existing details are protected (GATEWAY-DESIGN §9.10)', () => {
    expect(MAIL_INSTRUCTIONS).toContain('mail_send delivers directly only to allowlisted recipients and otherwise saves a draft for the owner to review; that is expected behaviour, not an error.');
    expect(CALENDAR_INSTRUCTIONS).toContain('Shared calendars are protected, and some writes are refused by policy.');
    expect(CONTACTS_INSTRUCTIONS).toContain('A contact\'s existing details are protected, and some writes are refused by policy.');
    for (const s of [MAIL_INSTRUCTIONS, CALENDAR_INSTRUCTIONS, CONTACTS_INSTRUCTIONS]) expect(SERVER_INSTRUCTIONS).toContain(s);
  });

  it('rejects tool arguments with more than 2000 elements (maxToolInputElements)', async () => {
    const h = harness();
    const r = await callTool(h, 'mail_update', { account: 'icloud', ids: Array.from({ length: 2100 }, () => 'x') });
    expect(r.isError).toBe(true);
    expect(h.fake.calls).toHaveLength(0);
  });
});

describe('registerBridgeTool', () => {
  async function call(server: McpServer, name: string, args: unknown): Promise<ToolResult> {
    const handler = createMcpHandler(() => server, { legacy: 'stateless', responseMode: 'json' });
    const res = await handler.fetch(new Request('https://bridge.test/mcp', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
    }));
    return (await readRpc(null, res)).result as ToolResult;
  }

  it('a core tool validates with its input; a category tool gets the raw arguments; both are rendered; errors never throw', async () => {
    const t = createTestDeps();
    const td = tdOf(t);
    const seen: unknown[] = [];
    const server = new McpServer({ name: 'x', version: '1' }, { capabilities: { tools: { listChanged: false } } });
    registerBridgeTool(server, td, {
      name: 'core_tool', title: 'c', description: 'core tool for the test', family: 'always', annotations: READ_ONLY,
      input: z.object({ a: z.string() }).strict(), run: async (i) => { seen.push(i); return { ok: i.a }; },
    });
    registerBridgeTool(server, td, {
      name: 'cat_tool', title: 'c', description: 'category tool for the test', family: { category: 'mail', op: 'read' }, annotations: READ_ONLY,
      input: z.object({ b: z.string() }).strict(), call: async (args) => { seen.push(args); return { raw: true }; },
    });
    expect((await call(server, 'core_tool', { a: 1 })).isError).toBe(true);
    expect(seen).toEqual([]);
    expect((await call(server, 'core_tool', { a: 'x' })).isError).not.toBe(true);
    expect((await call(server, 'cat_tool', { b: 1, extra: 'raw' })).isError).not.toBe(true);
    expect(seen).toEqual([{ a: 'x' }, { b: 1, extra: 'raw' }]);
    const lines = t.records().filter((r) => r.event === 'tool_call').map((r) => [r.tool, r.code]);
    expect(lines).toEqual([['core_tool', 'invalid_input'], ['core_tool', 'ok'], ['cat_tool', 'ok']]);
  });
});
