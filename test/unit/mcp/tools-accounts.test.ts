// accounts_list (GATEWAY-DESIGN §9.3; D6b plan §2 row 2): `{category?}` → `{accounts:[{account, label, status,
// categories:{<c>:{tags, connector, access, capabilities, status?}}}], tags}` for the bindings the grant sees. Access is
// after policy (read-only / read-write / read-write-send / read-write-draft). Enveloped (labels are data). Listed for every
// configuration and grant, right after account_info. No provider call.
import { createMcpHandler } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import type { GrantView } from '../../../src/gateway/accounts';
import { connectorManifest } from '../../../src/gateway/registry';
import { buildServer } from '../../../src/mcp/server';
import { ACCOUNTS_LIST_DESCRIPTION } from '../../../src/mcp/tools/accounts';
import { callTool, enveloped, errorOf, expectNoCanary, harness, listTools, readRpc, resetSeam, type Harness } from './helpers';

afterEach(() => {
  resetSeam();
  __setGatewayConfigForTest(null);
});

async function callWithGrant(h: Harness, grant: GrantView, args: unknown): Promise<any> {
  const handler = createMcpHandler(() => buildServer({ deps: h.deps, scope: h.scope, nonce: 'abcdEFGH', grant }), { legacy: 'stateless', responseMode: 'json' });
  const res = await handler.fetch(new Request('https://bridge.test/mcp', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'accounts_list', arguments: args } }),
  }));
  return enveloped((await readRpc(null, res)).result as never).result;
}

describe('accounts_list', () => {
  it('is listed right after account_info, read-only, with a static description that names no account', async () => {
    const h = harness();
    const tools = await listTools(h);
    expect(tools.slice(0, 2).map((t) => t.name)).toEqual(['account_info', 'accounts_list']);
    const t = tools[1]!;
    expect(t.title).toBe('List accounts');
    expect(t.description).toBe(ACCOUNTS_LIST_DESCRIPTION);
    expect(t.annotations).toEqual({ readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false });
    expect(Object.keys(t.inputSchema.properties)).toEqual(['category']);
    expect(t.inputSchema.additionalProperties).toBe(false);
    expect(ACCOUNTS_LIST_DESCRIPTION).not.toMatch(/(?<![A-Za-z])(icloud|m365|gmail)(?![A-Za-z])|iCloud/);
  });

  it('the synthesized iCloud account: three categories, their connectors, access after policy and capabilities; enveloped', async () => {
    const h = harness();
    const r = enveloped(await callTool(h, 'accounts_list', {})).result;
    expect(Object.keys(r)).toEqual(['accounts', 'tags']);
    expect(r.accounts).toHaveLength(1);
    const a = r.accounts[0];
    expect(Object.keys(a)).toEqual(['account', 'label', 'status', 'categories']);
    expect(a.account).toBe('icloud');
    expect(a.status).toBe('ok');
    expect(Object.keys(a.categories)).toEqual(['mail', 'calendar', 'contacts']);
    expect(a.categories.mail).toMatchObject({ connector: 'icloud-mail', access: 'read-write-send' });
    expect(a.categories.calendar).toMatchObject({ connector: 'icloud-calendar', access: 'read-write' });
    expect(a.categories.contacts).toMatchObject({ connector: 'icloud-contacts', access: 'read-write' });
    for (const c of Object.keys(a.categories)) {
      const entry = a.categories[c];
      expect(entry.capabilities).toEqual([...(connectorManifest(entry.connector)?.decl.baseCapabilities ?? [])]);
      expect(Array.isArray(entry.tags)).toBe(true);
      expect(Object.hasOwn(entry, 'status')).toBe(false);
    }
    expect(r.tags).toEqual([...new Set(Object.values(a.categories).flatMap((e: any) => e.tags as string[]))].sort());
    expect(h.fake.calls).toHaveLength(0);
    expect(h.egressCalls).toHaveLength(0);
    expectNoCanary(h);
  });

  it('access follows the effective families and policy: no send → read-write; no write and no send → read-only', async () => {
    const noSend = enveloped(await callTool(harness({ env: { CAP_MAIL_SEND: 'false' } }), 'accounts_list', {})).result;
    expect(noSend.accounts[0].categories.mail.access).toBe('read-write');
    resetSeam();
    const readOnly = enveloped(await callTool(harness({ env: { CAP_MAIL_SEND: 'false', CAP_MAIL_WRITE: 'false' } }), 'accounts_list', {})).result;
    expect(readOnly.accounts[0].categories.mail.access).toBe('read-only');
    resetSeam();
    __setGatewayConfigForTest({ version: 1, tags: { personal: { policy: { draftOnly: true } } }, accounts: [] });
    const draft = enveloped(await callTool(harness(), 'accounts_list', {})).result;
    expect(draft.accounts[0].categories.mail.access).toBe('read-write-draft');
  });

  it('category limits the list to one category', async () => {
    const h = harness();
    const r = enveloped(await callTool(h, 'accounts_list', { category: 'calendar' })).result;
    expect(r.accounts.map((a: any) => Object.keys(a.categories))).toEqual([['calendar']]);
    const none = enveloped(await callTool(harness({ env: { DAV_USERNAME: undefined } }), 'accounts_list', { category: 'contacts' })).result;
    expect(none.accounts).toEqual([]);
  });

  it('a grant sees only its bindings: no tag in common → nothing (SEC-103)', async () => {
    const h = harness();
    expect(await callWithGrant(h, { tags: [] }, {})).toEqual({ accounts: [], tags: [] });
    const all = await callWithGrant(h, { tags: '*' }, {});
    expect(all.accounts.map((a: any) => a.account)).toEqual(['icloud']);
  });

  it('rejects an unknown category or argument', async () => {
    const h = harness();
    expect(errorOf(await callTool(h, 'accounts_list', { category: 'tasks' }))).toMatchObject({ code: 'invalid_input', field: 'category' });
    expect(errorOf(await callTool(h, 'accounts_list', { account: 'icloud' }))).toMatchObject({ code: 'invalid_input', field: 'account', reason: 'unknown_field' });
  });
});
