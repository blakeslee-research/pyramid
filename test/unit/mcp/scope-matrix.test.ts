// The scope matrix (GATEWAY-DESIGN §17.3; D6b plan §2 and §6): every tool, called under the grants '*', each single tag
// and tag pairs, over the §7.2 worked-example configuration. For every grant:
//  - the listed tools are exactly those a visible binding enables (the rest of SEC-82 is test/unit/mcp/server.test.ts);
//  - no result, error or hint of any call names an account, label or tag the grant cannot see;
//  - SEC-81: naming an invisible account (in `accounts`, in `account`, or inside an id) gets the same answer as naming an
//    account that does not exist, and reaches no service.
// Grants are synthetic (ToolDeps.grant, tests only): in D6b every live grant sees everything.
// Run 2 S2: the worked example's file-declared Google and Microsoft accounts no longer get a family (the M365_* / GMAIL_*
// variables are gone); two panel accounts are declared through stored settings on top (a Microsoft and a Google one, tag
// `work`, reads and writes on), so the matrix still covers visible and invisible REST accounts.
import { createMcpHandler } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import { withSettings } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { secretRefOf } from '../../../src/settings/doc';
import { visibleBindings, type GrantView } from '../../../src/gateway/accounts';
import { buildServer } from '../../../src/mcp/server';
import { FAKE_IDS } from '../../fakes/fake-entries';
import { panelAccount, panelDoc, panelSnapshot, STRONG_KEY, WORKED_EXAMPLE, WORKED_EXAMPLE_SECRETS } from '../config/helpers';
import { harness, readRpc, resetSeam, type Harness } from './helpers';

afterEach(() => {
  resetSeam();
  __setGatewayConfigForTest(null);
});

const ENV = { ...WORKED_EXAMPLE_SECRETS, LINKED_TOKEN_KEY: STRONG_KEY } as Partial<Env>;

const GRANTS: readonly GrantView[] = [
  { tags: '*' }, { tags: ['personal'] }, { tags: ['family'] }, { tags: ['work'] }, { tags: ['school'] }, { tags: ['finance'] },
  { tags: ['personal', 'work'] }, { tags: ['school', 'finance'] }, { tags: ['family', 'work'] },
];

// Second-format ids of the iCloud account (the grammar of plan §1).
const b64 = (s: string): string => btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const MSG = `m2.icloud.${b64(FAKE_IDS.message.slice(3))}`;
const EVENT = `e2.icloud.${FAKE_IDS.event.slice(3)}`;
const CONTACT = `c2.icloud.${FAKE_IDS.contact.slice(3)}`;
const RANGE = { start: { date: '2026-11-13' }, end: { date: '2026-11-14' } };

/** One call per tool, with minimal valid arguments (writes name the iCloud account). */
const CALLS: readonly (readonly [string, Record<string, unknown>])[] = [
  ['account_info', {}], ['accounts_list', {}],
  ['mail_list_folders', {}], ['mail_search', {}], ['mail_get', { id: MSG }], ['mail_get_attachment', { id: MSG, index: 0 }],
  ['mail_update', { account: 'icloud', ids: [MSG], markRead: true }], ['mail_draft', { account: 'icloud', subject: 's', body: 'b' }],
  ['mail_send', { account: 'icloud', to: ['friend@example.org'], subject: 's', body: 'b' }],
  ['calendar_list_calendars', {}], ['calendar_list_events', RANGE], ['calendar_get_event', { eventId: EVENT }],
  ['calendar_create_event', { account: 'icloud', summary: 'x', ...RANGE }],
  ['calendar_update_event', { account: 'icloud', eventId: EVENT, etag: '"e1"', scope: 'all', changes: { summary: 'y' } }],
  ['calendar_delete_event', { account: 'icloud', eventId: EVENT, etag: '"e1"', scope: 'all' }],
  ['calendar_respond', { account: 'icloud', eventId: EVENT, etag: '"e1"', response: 'accepted' }],
  ['contacts_search', {}], ['contacts_get', { id: CONTACT }],
  ['contacts_upsert', { account: 'icloud', fields: { fullName: 'A' } }], ['contacts_delete', { account: 'icloud', id: CONTACT, etag: '"c1"' }],
];

/** The worked example, plus two panel accounts (apps whose ids do not collide with the file's `corp` and `google`). */
async function setup(): Promise<Harness> {
  __setGatewayConfigForTest(WORKED_EXAMPLE);
  const h = harness({ env: ENV });
  const ms = { id: 'pms', clientId: '22222222-2222-2222-2222-222222222222' };
  const g = { id: 'pgoogle', clientId: '2222222222-def.apps.googleusercontent.com' };
  const doc = panelDoc({
    apps: {
      pms: { provider: 'microsoft', label: 'Panel Microsoft', clientId: ms.clientId, authority: 'common', secretRef: await secretRefOf(ms) },
      pgoogle: { provider: 'google', label: 'Panel Google', clientId: g.clientId, authority: 'google', secretRef: await secretRefOf(g) },
    },
    accounts: [panelAccount('work-ms', 'pms'), panelAccount('work-g', 'pgoogle')],
  });
  h.deps.cfg = withSettings(h.deps.cfg, panelSnapshot(doc));
  return h;
}

async function rpc(h: Harness, grant: GrantView, method: string, params: Record<string, unknown>): Promise<{ text: string; msg: Record<string, unknown> }> {
  const handler = createMcpHandler(() => buildServer({ deps: h.deps, scope: h.scope, nonce: 'abcdEFGH', grant }), { legacy: 'stateless', responseMode: 'json' });
  const res = await handler.fetch(new Request('https://bridge.test/mcp', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  }));
  const msg = await readRpc(null, res);
  return { text: JSON.stringify(msg), msg };
}

/** What `grant` must never see: accounts, labels and tags of bindings it does not see (and that no visible binding shares). */
function invisibleOf(h: Harness, grant: GrantView): { ids: string[]; labels: string[]; tags: string[] } {
  const all = visibleBindings(h.deps, { tags: '*' });
  const seen = visibleBindings(h.deps, grant);
  const seenIds = new Set(seen.map((b) => b.account));
  const seenTags = new Set(seen.flatMap((b) => [...b.tags]));
  const seenLabels = new Set(seen.map((b) => b.label));
  return {
    ids: [...new Set(all.map((b) => b.account))].filter((a) => !seenIds.has(a)),
    labels: [...new Set(all.map((b) => b.label))].filter((l) => !seenLabels.has(l)),
    tags: [...new Set(all.flatMap((b) => [...b.tags]))].filter((t) => !seenTags.has(t)),
  };
}

function expectNothingOf(text: string, inv: { ids: string[]; labels: string[]; tags: string[] }, where: string): void {
  for (const id of inv.ids) {
    for (const form of [`"${id}"`, `.${id}.`, `account:${id}`, `\\"${id}\\"`]) expect(text.includes(form), `${where}: account ${id} as ${form}`).toBe(false);
  }
  for (const l of inv.labels) expect(text.includes(l), `${where}: label ${l}`).toBe(false);
  // A tag is named where the core puts tags: an element of a `tags` array (items, sources, accounts_list), a `tag:<t>`
  // scope key (account_info), or the `tags` list of accounts_list. (A contact's email label "work" is user data, not a tag.)
  const tagLists = tagArraysOf(text);
  for (const t of inv.tags) {
    expect(tagLists.some((l) => l.includes(t)), `${where}: tag ${t} in a tags array ${around(text, t)}`).toBe(false);
    expect(text.includes(`tag:${t}`), `${where}: tag scope ${t}`).toBe(false);
  }
}

/** Every `tags` array anywhere in the message, including inside JSON text content (parsed recursively). */
function tagArraysOf(text: string): string[][] {
  const out: string[][] = [];
  const walk = (v: unknown): void => {
    if (typeof v === 'string') {
      if (v.startsWith('{') || v.startsWith('[')) { try { walk(JSON.parse(v)); } catch { /* not JSON */ } }
      return;
    }
    if (Array.isArray(v)) { for (const x of v) walk(x); return; }
    if (v !== null && typeof v === 'object') {
      for (const [k, x] of Object.entries(v)) {
        if (k === 'tags' && Array.isArray(x)) out.push(x.filter((y): y is string => typeof y === 'string'));
        // Core-written prose (error hints and reasons, outcome sentences) counts as naming: split into words.
        if ((k === 'hint' || k === 'reason' || k === 'outcome') && typeof x === 'string') out.push(x.split(/[^A-Za-z0-9_-]+/));
        walk(x);
      }
    }
  };
  walk(JSON.parse(text));
  return out;
}

/** The text around the first quoted occurrence of `t` (failure messages only). */
function around(text: string, t: string): string {
  const i = Math.max(text.indexOf(`"${t}"`), text.indexOf(`\\"${t}\\"`));
  return i < 0 ? '' : text.slice(Math.max(0, i - 160), i + 60);
}

/** An error result's payload without its correlation id (to compare two answers). */
function errorPayload(msg: Record<string, unknown>): Record<string, unknown> | null {
  const r = msg.result as { isError?: boolean; content?: { text: string }[] } | undefined;
  if (r?.isError !== true) return null;
  const { correlationId: _cid, ...rest } = (JSON.parse(r.content![0]!.text) as { error: Record<string, unknown> }).error;
  return rest;
}

describe('the scope matrix over the worked example', () => {
  it('the fixture is non-trivial: several accounts, some invisible to most single-tag grants', async () => {
    const h = await setup();
    const all = visibleBindings(h.deps, { tags: '*' });
    expect(new Set(all.map((b) => b.account)).size).toBeGreaterThan(2);
    // The panel accounts are there, with reads and writes enabled (the provider families are on), visible to `work` only.
    expect(all.filter((b) => b.account.startsWith('work-')).map((b) => [b.account, b.binding.connector, b.ops.write])).toEqual([
      ['work-ms', 'graph-mail', true], ['work-g', 'gmail-mail', true],
    ]);
    expect(invisibleOf(h, { tags: ['personal'] }).ids).toEqual(expect.arrayContaining(['work-ms', 'work-g']));
    expect(invisibleOf(h, { tags: ['school'] }).ids.length).toBeGreaterThan(0);
  });

  it('per grant: the listing is the visible bindings\' tools, and no answer of any tool names anything invisible', async () => {
    for (const grant of GRANTS) {
      const h = await setup();
      const where = JSON.stringify(grant.tags);
      const inv = invisibleOf(h, grant);
      const list = await rpc(h, grant, 'tools/list', {});
      const names = ((list.msg.result as { tools: { name: string }[] }).tools).map((t) => t.name);
      expect(names.slice(0, 2), where).toEqual(['account_info', 'accounts_list']);
      expectNothingOf(list.text, inv, `${where} tools/list`);
      for (const [name, args] of CALLS) {
        const { text } = await rpc(h, grant, 'tools/call', { name, arguments: args });
        expectNothingOf(text, inv, `${where} ${name}`);
      }
      // Fan-out reads target visible accounts only: every source is visible.
      for (const name of ['mail_search', 'contacts_search', 'calendar_list_calendars']) {
        if (!names.includes(name)) continue;
        const { msg } = await rpc(h, grant, 'tools/call', { name, arguments: {} });
        const r = msg.result as { isError?: boolean; content: { text: string }[] };
        if (r.isError === true) continue;
        const sources = (JSON.parse(r.content[0]!.text) as { result: { sources: { account: string }[] } }).result.sources;
        for (const s of sources) expect(inv.ids, `${where} ${name}`).not.toContain(s.account);
      }
      resetSeam();
      __setGatewayConfigForTest(null);
    }
  });

  it('SEC-81: an invisible account gets exactly the answer of an unknown one, in accounts, account and ids, and nothing runs', async () => {
    for (const grant of GRANTS.filter((g) => g.tags !== '*')) {
      const h = await setup();
      const inv = invisibleOf(h, grant);
      for (const hidden of inv.ids) {
        const probes: readonly (readonly [string, (a: string) => Record<string, unknown>])[] = [
          ['mail_search', (a) => ({ accounts: [a] })],
          ['contacts_search', (a) => ({ accounts: [a] })],
          ['calendar_list_calendars', (a) => ({ accounts: [a] })],
          ['contacts_get', (a) => ({ id: `c2.${a}.L2NhcmQvMS52Y2Y` })],
          ['mail_get', (a) => ({ id: `m2.${a}.QUFBQUFBQUE` })],
          ['contacts_upsert', (a) => ({ account: a, fields: { fullName: 'A' } })],
          ['mail_draft', (a) => ({ account: a, subject: 's', body: 'b' })],
        ];
        for (const [name, args] of probes) {
          const hiddenAnswer = errorPayload((await rpc(h, grant, 'tools/call', { name, arguments: args(hidden) })).msg);
          const unknownAnswer = errorPayload((await rpc(h, grant, 'tools/call', { name, arguments: args('nosuch-account') })).msg);
          if (hiddenAnswer === null && unknownAnswer === null) continue;   // the tool is not listed for this grant either way
          expect(hiddenAnswer, `${JSON.stringify(grant.tags)} ${name} ${hidden}`).toEqual(unknownAnswer);
        }
      }
      expect(h.fake.calls).toEqual([]);
      expect(h.egressCalls).toEqual([]);
      resetSeam();
      __setGatewayConfigForTest(null);
    }
  });
});
