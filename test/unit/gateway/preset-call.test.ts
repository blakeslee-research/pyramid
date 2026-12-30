// Calling a preset (deploy S3, src/gateway/tools.ts handleCall with a preset entry), through the real library and
// buildServer over the fake entries:
//  - a fixed or removed key the model supplies is refused first (invalid_input{field, reason:'fixed_by_preset', hint}),
//    even with the fixed value itself, and nothing is called;
//  - otherwise the base runs on `{...args, ...fixed}`: the entry receives the fixed values; the base's own schema, its
//    Δ4 refusal and its errors are unchanged; a fixed value the base's WHOLE schema refuses is preset_value_invalid;
//  - idempotency is the base's: the key `mail_send:<key>`, shared with the base called directly (a replay across the two
//    with the same merged input; another input with the same key is invalid_input{idempotencyKey});
//  - below the wrapper nothing sees the called name (the category's own `gate` line names the base);
//  - B-4: preset_value_invalid only when the fixed value fails its own field's schema; the agent's own mistake reported on a
//    fixed key (too many recipients with its cc, a replyToId with a fixed forwardId) keeps the base's error;
//  - B-2: a fixed `account` or any fixed `accounts` entry the grant no longer sees unlists the preset (account_gone);
//  - cursors are the base's: shared with the preset exactly when the merged query is the same, refused otherwise;
//  - a mail_send preset with `to` fixed sends to exactly the fixed recipients, a reply included.
import { createMcpHandler } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { toolSurface } from '../../../src/gateway/surface';
import { catalogTool } from '../../../src/gateway/tool-catalog';
import { presetHasTarget, presetTargetProblem } from '../../../src/gateway/tools';
import { buildServer, type ToolDeps } from '../../../src/mcp/server';
import { composeMessage } from '../../../src/protocols/mime/compose';
import { parseToolsItems, toolsViewOf, type BuiltinOverride, type BuiltinToolName, type PresetDef, type ToolsView } from '../../../src/settings/tools-doc';
import { FAKE_IDS, fakeEnvelope } from '../../fakes/fake-entries';
import { enveloped, errorOf, harness, ICLOUD, readRpc, resetSeam, v2Of, type Harness, type ToolResult } from '../mcp/helpers';

afterEach(() => resetSeam());

function viewOf(items: { builtin?: Partial<Record<BuiltinToolName, BuiltinOverride>>; presets?: Record<string, PresetDef> }): ToolsView {
  const parsed = parseToolsItems({ builtin: items.builtin ?? {}, presets: items.presets ?? {} });
  if (parsed === null) throw new Error('fixture: the tools items do not parse');
  return toolsViewOf(parsed);
}

async function call(h: Harness, view: ToolsView | null, name: string, args: unknown): Promise<ToolResult> {
  const td: ToolDeps = { deps: h.deps, scope: h.scope, nonce: 'abcdEFGH', surface: toolSurface(view), calledName: name };
  const handler = createMcpHandler(() => buildServer(td), { legacy: 'stateless', responseMode: 'auto' });
  const res = await handler.fetch(new Request('https://bridge.test/mcp', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
  }));
  const msg = await readRpc(null, res);
  if (msg.error !== undefined) throw new Error(`JSON-RPC error: ${JSON.stringify(msg.error)}`);
  return msg.result as ToolResult;
}

const ACCOUNTANT = 'friend@example.org';
const FIXED_HINT = 'The owner fixed this argument in this tool; leave it out. If the tool list looks out of date, start a new conversation.';
const PRESETS: Record<string, PresetDef> = {
  send_to_accountant: { base: 'mail_send', description: 'Send to the accountant.', fixed: { to: [ACCOUNTANT] }, blocked: ['cc', 'bcc'] },
  search_icloud_inbox: { base: 'mail_search', description: 'Search the iCloud inbox.', fixed: { accounts: ['icloud'], folder: 'inbox' }, blocked: ['includeSnippets'] },
  search_personal: { base: 'mail_search', description: 'Search personal accounts.', fixed: { tags: ['personal'] }, blocked: [] },
  read_short: { base: 'mail_get', description: 'Read briefly.', fixed: { maxChars: 2000 }, blocked: [] },
  draft_icloud: { base: 'mail_draft', description: 'Draft in iCloud.', fixed: { account: 'icloud' }, blocked: [] },
  draft_both_refs: { base: 'mail_draft', description: 'A preset the base refuses as a whole.', fixed: { replyToId: v2Of(FAKE_IDS.message), forwardId: v2Of(FAKE_IDS.message) }, blocked: [] },
};
const VIEW = (): ToolsView => viewOf({ presets: PRESETS });
const MAIL = { subject: 'Hi', body: 'Hello' };

describe('fixed and removed keys the model supplies are refused first', () => {
  for (const [name, args, field] of [
    ['send_to_accountant', { ...ICLOUD, ...MAIL, to: ['stranger@example.net'] }, 'to'],
    ['send_to_accountant', { ...ICLOUD, ...MAIL, to: [ACCOUNTANT] }, 'to'],          // even the fixed value itself
    ['send_to_accountant', { ...ICLOUD, ...MAIL, cc: [ACCOUNTANT] }, 'cc'],          // a removed key
    ['send_to_accountant', { ...ICLOUD, ...MAIL, bcc: [] }, 'bcc'],                    // any value, even an empty one
    ['search_icloud_inbox', { accounts: ['icloud'] }, 'accounts'],
    ['search_icloud_inbox', { includeSnippets: false }, 'includeSnippets'],
    ['read_short', { id: v2Of(FAKE_IDS.message), maxChars: 5000 }, 'maxChars'],
    ['draft_icloud', { account: 'icloud', ...MAIL, to: [ACCOUNTANT] }, 'account'],
  ] as const) {
    it(`${name}: ${field} supplied → fixed_by_preset, nothing called`, async () => {
      const h = harness();
      const r = await call(h, VIEW(), name, args);
      expect(errorOf(r)).toMatchObject({ code: 'invalid_input', field, reason: 'fixed_by_preset', hint: FIXED_HINT });
      expect(h.fake.calls).toEqual([]);
    });
  }

  it('the refusal comes before the base\'s schema: a fixed key and an invalid other field answer fixed_by_preset', async () => {
    const h = harness();
    const r = await call(h, VIEW(), 'send_to_accountant', { ...ICLOUD, to: [ACCOUNTANT], subject: 7, body: 'b' });
    expect(errorOf(r)).toMatchObject({ field: 'to', reason: 'fixed_by_preset' });
  });
});

describe('the base runs on the merged input', () => {
  it('send: the entry gets the fixed recipient; the result, the decision and the idempotency key are the base\'s', async () => {
    const h = harness();
    const r = await call(h, VIEW(), 'send_to_accountant', { ...ICLOUD, ...MAIL, idempotencyKey: 'k-0001-preset' });
    expect(enveloped(r).result.gate.decision).toBe('send');
    const sent = h.fake.callsTo('mail', 'send');
    expect(sent).toHaveLength(1);
    expect(sent[0]!.args[0]).toMatchObject({ to: [ACCOUNTANT], subject: 'Hi', body: 'Hello' });
    expect((sent[0]!.args[0] as { cc?: unknown }).cc).toBeUndefined();
    expect([...h.state.idem.keys()]).toEqual(['mail_send:k-0001-preset']);
    expect(h.state.audit.map((x) => [x.tool, x.decision])).toEqual([['mail_send/send_to_accountant', 'send']]);
    // Below the wrapper: the category's gate line names the base.
    expect(h.records().filter((x) => x.event === 'gate').map((x) => x.tool)).toEqual(['mail_send']);
    const line = h.records().find((x) => x.event === 'tool_call')!;
    expect([line.tool, line.called]).toEqual(['mail_send', 'send_to_accountant']);
  });

  it('idempotency is shared with the base: the same key and merged input replays; another input with the same key is refused', async () => {
    const h = harness();
    await call(h, VIEW(), 'send_to_accountant', { ...ICLOUD, ...MAIL, idempotencyKey: 'k-0002-shared' });
    const replay = await call(h, VIEW(), 'mail_send', { ...ICLOUD, ...MAIL, idempotencyKey: 'k-0002-shared', to: [ACCOUNTANT] });
    expect(replay.isError).not.toBe(true);
    expect(h.fake.callsTo('mail', 'send')).toHaveLength(1);
    const other = await call(h, VIEW(), 'mail_send', { ...ICLOUD, ...MAIL, idempotencyKey: 'k-0002-shared', to: ['stranger@example.net'] });
    expect(errorOf(other)).toMatchObject({ code: 'invalid_input', field: 'idempotencyKey' });
    expect(h.fake.callsTo('mail', 'send')).toHaveLength(1);
  });

  it('fan-out with fixed accounts and folder: the search runs on iCloud\'s inbox; the model\'s other arguments pass', async () => {
    const h = harness();
    const r = await call(h, VIEW(), 'search_icloud_inbox', { text: 'invoice', limit: 5 });
    expect(r.isError).not.toBe(true);
    const q = h.fake.callsTo('mail', 'search')[0]!.args[0] as Record<string, unknown>;
    expect(q).toMatchObject({ text: 'invoice', folder: 'inbox', limit: 5 });
  });

  it('fan-out with fixed tags: the accounts carrying the tag', async () => {
    const h = harness();
    expect((await call(h, VIEW(), 'search_personal', {})).isError).not.toBe(true);
    expect(h.fake.callsTo('mail', 'search')).toHaveLength(1);
  });

  it('by id with a fixed maxChars: the entry reads with it', async () => {
    const h = harness();
    expect((await call(h, VIEW(), 'read_short', { id: v2Of(FAKE_IDS.message) })).isError).not.toBe(true);
    expect(h.fake.callsTo('mail', 'get')[0]!.args).toEqual([FAKE_IDS.message, { maxChars: 2000 }]);
  });

  it('a write with a fixed account: the model names no account; the base\'s Δ4 and schema answers are unchanged', async () => {
    const h = harness();
    expect((await call(h, VIEW(), 'draft_icloud', { ...MAIL, to: [ACCOUNTANT] })).isError).not.toBe(true);
    expect(h.fake.callsTo('mail', 'saveDraft')).toHaveLength(1);
    // The base's own refusals stand: a missing subject is the base's invalid_input{field:'subject'}.
    expect(errorOf(await call(h, VIEW(), 'draft_icloud', { body: 'b' }))).toMatchObject({ code: 'invalid_input', field: 'subject' });
    // A read preset with `account` is Δ4's answer, as for the base.
    expect(errorOf(await call(h, VIEW(), 'search_personal', { account: 'icloud' }))).toMatchObject({ code: 'invalid_input', field: 'account', reason: 'unknown_field' });
  });

  // B-4 (changed expectation): before the fix this preset answered preset_value_invalid. Both fixed values pass their own
  // field's schema; the problem is the base's rule over two fields, reported on forwardId, so the base's own error stands
  // (the same error a direct call of the base with the merged input gives). The case is a documented limit: a preset whose
  // fixed values conflict with each other is listed and every call of it fails with the base's error.
  it('fixed values that each pass their field but conflict as a whole: the base\'s own error, unchanged; nothing called', async () => {
    const h = harness();
    const r = await call(h, VIEW(), 'draft_both_refs', { ...ICLOUD, ...MAIL });
    const e = errorOf(r);
    expect(e).toMatchObject({ code: 'invalid_input', field: 'forwardId' });
    expect(e.reason).not.toBe('preset_value_invalid');
    const direct = errorOf(await call(h, VIEW(), 'mail_draft', { ...ICLOUD, ...MAIL, replyToId: v2Of(FAKE_IDS.message), forwardId: v2Of(FAKE_IDS.message) }));
    expect({ ...e, correlationId: '' }).toEqual({ ...direct, correlationId: '' });
    expect(h.fake.calls).toEqual([]);
  });
});

// ----- B-4: preset_value_invalid only when the field's own schema refuses the fixed value -----

/** A tools view built by hand (no validation), for a fixed value no validator would accept. */
function rawView(presets: Record<string, PresetDef>): ToolsView {
  const p = Object.create(null) as Record<string, PresetDef>;
  for (const k of Object.keys(presets)) p[k] = presets[k]!;
  return Object.freeze({ builtin: Object.create(null), presets: p, failClosed: false }) as unknown as ToolsView;
}

const PRESET_VALUE_HINT = 'This preset has a value that is no longer valid; tell the owner.';

describe('B-4: the agent\'s own mistake keeps the base\'s error; only a fixed value its field refuses is blamed on the preset', () => {
  const B4: Record<string, PresetDef> = {
    send_fixed_to: { base: 'mail_send', description: 'Send to the accountant.', fixed: { to: [ACCOUNTANT] }, blocked: [] },
    forward_fixed: { base: 'mail_draft', description: 'Forward one email.', fixed: { forwardId: v2Of(FAKE_IDS.message) }, blocked: [] },
  };
  const view = (): ToolsView => viewOf({ presets: B4 });
  const same = (a: Record<string, unknown>, b: Record<string, unknown>): void => expect({ ...a, correlationId: '' }).toEqual({ ...b, correlationId: '' });

  it('`to` fixed, the agent\'s cc pushes the total over the recipient limit: the base\'s invalid_input{field:"to"}, as a direct call', async () => {
    const h = harness();
    const cc = Array.from({ length: 50 }, (_, i) => `p${i}@example.org`);
    const e = errorOf(await call(h, view(), 'send_fixed_to', { ...ICLOUD, ...MAIL, cc }));
    expect(e).toMatchObject({ code: 'invalid_input', field: 'to' });
    expect(e.reason).not.toBe('preset_value_invalid');
    expect(e.hint).not.toBe(PRESET_VALUE_HINT);
    same(e, errorOf(await call(h, null, 'mail_send', { ...ICLOUD, ...MAIL, cc, to: [ACCOUNTANT] })));
    expect(h.fake.calls).toEqual([]);
  });

  it('`forwardId` fixed, the agent passes replyToId: the base\'s invalid_input{field:"forwardId"}, as a direct call', async () => {
    const h = harness();
    const e = errorOf(await call(h, view(), 'forward_fixed', { ...ICLOUD, ...MAIL, replyToId: v2Of(FAKE_IDS.message) }));
    expect(e).toMatchObject({ code: 'invalid_input', field: 'forwardId' });
    expect(e.reason).not.toBe('preset_value_invalid');
    same(e, errorOf(await call(h, null, 'mail_draft', { ...ICLOUD, ...MAIL, replyToId: v2Of(FAKE_IDS.message), forwardId: v2Of(FAKE_IDS.message) })));
    expect(h.fake.calls).toEqual([]);
  });

  it('a fixed value its own field refuses (maxChars 5; 1,000 to 100,000): preset_value_invalid naming the field; nothing called', async () => {
    const h = harness();
    const v = rawView({ read_tiny: { base: 'mail_get', description: 'Read a little.', fixed: { maxChars: 5 }, blocked: [] } });
    const r = await call(h, v, 'read_tiny', { id: v2Of(FAKE_IDS.message) });
    expect(errorOf(r)).toMatchObject({ code: 'invalid_input', field: 'maxChars', reason: 'preset_value_invalid', hint: PRESET_VALUE_HINT });
    expect(h.fake.calls).toEqual([]);
  });

  it('without the agent\'s mistake both presets run', async () => {
    const h = harness();
    expect((await call(h, view(), 'send_fixed_to', { ...ICLOUD, ...MAIL })).isError).not.toBe(true);
    expect((await call(h, view(), 'forward_fixed', { ...ICLOUD, ...MAIL, to: [ACCOUNTANT] })).isError).not.toBe(true);
    expect(h.fake.callsTo('mail', 'send')).toHaveLength(1);
    expect(h.fake.callsTo('mail', 'saveDraft')).toHaveLength(1);
  });
});

// ----- B-2: a fixed account that is gone unlists the preset -----

async function listed(h: Harness, view: ToolsView): Promise<string[]> {
  const td: ToolDeps = { deps: h.deps, scope: h.scope, nonce: 'abcdEFGH', surface: toolSurface(view) };
  const handler = createMcpHandler(() => buildServer(td), { legacy: 'stateless', responseMode: 'auto' });
  const res = await handler.fetch(new Request('https://bridge.test/mcp', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
  }));
  return ((await readRpc(null, res)).result as { tools: { name: string }[] }).tools.map((t) => t.name);
}

describe('B-2: a preset whose fixed account(s) name an account no longer visible is not listed', () => {
  const B2: Record<string, PresetDef> = {
    search_mixed: { base: 'mail_search', description: 'Search two accounts.', fixed: { accounts: ['icloud', 'nowhere'] }, blocked: [] },
    search_gone: { base: 'mail_search', description: 'Search a removed account.', fixed: { accounts: ['nowhere'] }, blocked: [] },
    draft_gone: { base: 'mail_draft', description: 'Draft in a removed account.', fixed: { account: 'nowhere' }, blocked: [] },
    search_no_tag: { base: 'mail_search', description: 'Search a missing tag.', fixed: { tags: ['no-such-tag'] }, blocked: [] },
    search_icloud: { base: 'mail_search', description: 'Search iCloud.', fixed: { accounts: ['icloud'] }, blocked: [] },
    draft_icloud: { base: 'mail_draft', description: 'Draft in iCloud.', fixed: { account: 'icloud' }, blocked: [] },
  };

  it('one visible and one gone account: unlisted (account_gone), where before it was listed and every call failed', async () => {
    const h = harness();
    const view = viewOf({ presets: B2 });
    const names = await listed(h, view);
    for (const n of ['search_mixed', 'search_gone', 'draft_gone', 'search_no_tag']) expect(names, n).not.toContain(n);
    for (const n of ['search_icloud', 'draft_icloud']) expect(names, n).toContain(n);
    const td: ToolDeps = { deps: h.deps, scope: h.scope, nonce: 'abcdEFGH' };
    const s = toolSurface(view);
    const problem = (n: string): string | null => presetTargetProblem(catalogTool(s.byName(n)!.base)!.spec!, s.byName(n)!, td);
    expect(['search_mixed', 'search_gone', 'draft_gone', 'search_no_tag', 'search_icloud', 'draft_icloud'].map(problem))
      .toEqual(['account_gone', 'account_gone', 'account_gone', 'no_target', null, null]);
    expect(presetHasTarget(catalogTool('mail_search')!.spec!, s.byName('search_mixed')!, td)).toBe(false);
    // Calling the unlisted preset is the library's unknown-tool answer: nothing is called.
    const handler = createMcpHandler(() => buildServer({ ...td, surface: s, calledName: 'search_mixed' }), { legacy: 'stateless', responseMode: 'auto' });
    const res = await handler.fetch(new Request('https://bridge.test/mcp', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'search_mixed', arguments: {} } }),
    }));
    const m = await readRpc(null, res);
    const unknown = m.error !== undefined
      ? (m.error as { code: number }).code === -32602
      : (m.result as ToolResult).isError === true && /not found/i.test((m.result as ToolResult).content[0]?.text ?? '');
    expect(unknown, JSON.stringify(m)).toBe(true);
    expect(h.fake.calls).toEqual([]);
  });

  it('the base called with the same accounts refuses the whole call (unknown_account): why the preset is unlisted', async () => {
    const h = harness();
    expect(errorOf(await call(h, null, 'mail_search', { accounts: ['icloud', 'nowhere'] }))).toMatchObject({ code: 'invalid_input', field: 'accounts', reason: 'unknown_account' });
  });
});

// ----- cursors: a preset and its base share the base's cursors only for an identical merged query -----

describe('cursors between a preset and its base', () => {
  function paging(h: Harness): void {
    h.fake.mail.impl.search = async (q) => ({ items: [fakeEnvelope()], nextCursor: (q as { cursor?: string }).cursor === undefined ? 'pos-2' : null });
  }
  const nextOf = (r: ToolResult): string => enveloped(r).result.nextCursor as string;
  const positions = (h: Harness): unknown[] => h.fake.callsTo('mail', 'search').map((c) => (c.args[0] as { cursor?: string }).cursor ?? null);

  it('the base\'s cursor works with the preset when the merged query is the same, and the reverse; the next page is that query\'s', async () => {
    const h = harness();
    paging(h);
    const base = await call(h, VIEW(), 'mail_search', { accounts: ['icloud'], folder: 'inbox', text: 'invoice', limit: 1 });
    const c1 = nextOf(base);
    expect(c1).toMatch(/^p2\./);
    const viaPreset = await call(h, VIEW(), 'search_icloud_inbox', { text: 'invoice', limit: 1, cursor: c1 });
    expect(viaPreset.isError, JSON.stringify(viaPreset)).not.toBe(true);
    const presetFirst = await call(h, VIEW(), 'search_icloud_inbox', { text: 'invoice', limit: 1 });
    const c2 = nextOf(presetFirst);
    const viaBase = await call(h, VIEW(), 'mail_search', { accounts: ['icloud'], folder: 'inbox', text: 'invoice', limit: 1, cursor: c2 });
    expect(viaBase.isError, JSON.stringify(viaBase)).not.toBe(true);
    // first page, page 2 through the preset, first page through the preset, page 2 through the base
    expect(positions(h)).toEqual([null, 'pos-2', null, 'pos-2']);
    expect(h.fake.callsTo('mail', 'search').map((c) => (c.args[0] as { text?: string }).text)).toEqual(['invoice', 'invoice', 'invoice', 'invoice']);
  });

  it('another merged query: refused (invalid_input{field:"cursor"}) both ways, and no page of the other query is fetched', async () => {
    const h = harness();
    paging(h);
    // The base on another folder than the preset's fixed inbox.
    const cSent = nextOf(await call(h, VIEW(), 'mail_search', { accounts: ['icloud'], folder: 'sent', text: 'invoice', limit: 1 }));
    const n0 = h.fake.callsTo('mail', 'search').length;
    expect(errorOf(await call(h, VIEW(), 'search_icloud_inbox', { text: 'invoice', limit: 1, cursor: cSent }))).toMatchObject({ code: 'invalid_input', field: 'cursor' });
    expect(h.fake.callsTo('mail', 'search').length).toBe(n0);
    // The reverse: the preset's cursor with the base asking something else.
    const cPreset = nextOf(await call(h, VIEW(), 'search_icloud_inbox', { text: 'invoice', limit: 1 }));
    const n1 = h.fake.callsTo('mail', 'search').length;
    for (const args of [
      { accounts: ['icloud'], folder: 'sent', text: 'invoice', limit: 1, cursor: cPreset },
      { accounts: ['icloud'], folder: 'inbox', text: 'receipt', limit: 1, cursor: cPreset },
    ]) {
      expect(errorOf(await call(h, VIEW(), 'mail_search', args))).toMatchObject({ code: 'invalid_input', field: 'cursor' });
    }
    expect(h.fake.callsTo('mail', 'search').length).toBe(n1);
  });
});

// ----- the final send envelope of a preset with `to` fixed -----

describe('mail_send preset with `to` fixed: the final envelope is exactly the fixed recipients', () => {
  const ORIGINAL = {
    subject: 'Original', from: ['stranger@example.net'], replyTo: ['other@example.net'], to: ['someone@example.net'], date: null,
    messageIdHeader: '<orig@example.net>', references: null, text: 'Earlier text.',
  };

  for (const withReply of [false, true]) {
    it(withReply ? 'with the agent\'s replyToId (the reply\'s default recipients are not used)' : 'a new email', async () => {
      const h = harness();
      const view = viewOf({ presets: { send_fixed_to: { base: 'mail_send', description: 'Send to the accountant.', fixed: { to: [ACCOUNTANT] }, blocked: [] } } });
      const r = await call(h, view, 'send_fixed_to', { ...ICLOUD, ...MAIL, ...(withReply ? { replyToId: v2Of(FAKE_IDS.message) } : {}) });
      expect(r.isError, JSON.stringify(r)).not.toBe(true);
      const sent = h.fake.callsTo('mail', 'send');
      expect(sent).toHaveLength(1);
      const req = sent[0]!.args[0] as { to: string[]; cc?: string[]; bcc?: string[]; subject: string; body: string; replyToId?: string };
      expect(req.to).toEqual([ACCOUNTANT]);
      expect(req.replyToId).toBe(withReply ? FAKE_IDS.message : undefined);
      // The entry builds the message from that request: the envelope the outbound gate decides on is the fixed recipient only.
      const m = composeMessage({
        mode: 'send', from: 'owner@example.com', to: req.to, ...(req.cc !== undefined ? { cc: req.cc } : {}), ...(req.bcc !== undefined ? { bcc: req.bcc } : {}),
        subject: req.subject, body: req.body, ...(withReply ? { reply: ORIGINAL } : {}), now: 0, uuid: () => 'u-1',
      });
      expect(m.envelopeRecipients).toEqual([ACCOUNTANT]);
    });
  }
});
