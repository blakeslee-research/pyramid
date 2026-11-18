// The tool layer (src/gateway/tools.ts, D6b stage 2): the category tool specs, how they are registered, and the wrapper's
// order of steps (plan §3):
//  - registration order: account_info, accounts_list, then mail, calendar, contacts in today's order;
//  - each spec's category, op, targeting, write flag and legacy families; every spec follows the rules (specProblem);
//  - the published input is the spec's input plus the selectors (fan-out: accounts?, tags?; write: account), appended;
//  - a tool whose family is not effective is not listed (no family: only account_info and accounts_list);
//  - Δ1 stale ids and p1 cursors are answered BEFORE the schema (an unknown field or a bad value in the same call does not
//    win); Δ4 a read tool's `account` is refused with the hint; Δ5 a write without `account` is invalid_input{account};
//    nothing reaches a service, the idempotency table or the audit table's targets for any of them;
//  - ids reach the service in the first format and leave in the second; labels follow `id`;
//  - idempotency keys: `tool:key` for icloud (today's), `tool:<account>:key` otherwise; the fingerprint is today's;
//  - the audit row of an icloud write is today's row (no account; first-format targets);
//  - Run 2 S2: Google and Microsoft accounts declared through stored settings, any number per provider: each call reaches
//    the entry of ITS account (restEntry), ids take the first form of the account's KIND inside and its own name outside.
// The second-format ids expected here come from an independent statement of the grammar (plan §1), not the product encoder.
import { createMcpHandler } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { CALENDAR_TOOLS } from '../../../src/categories/calendar/tools';
import { CONTACTS_TOOLS } from '../../../src/categories/contacts/tools';
import { MAIL_TOOLS } from '../../../src/categories/mail/tools';
import { __setGatewayConfigForTest } from '../../../src/config/load';
import { withSettings, type Family } from '../../../src/core/config';
import { b64urlEncode, sha256Hex } from '../../../src/core/crypto';
import type { Env } from '../../../src/core/env';
import { BridgeError } from '../../../src/core/errors';
import { canonicalJson } from '../../../src/core/ids';
import {
  encodeOutputIds, idemKeyFor, label, runToolCore, specProblem, toolInputSchema, type AnyToolSpec, type SingleSpec,
} from '../../../src/gateway/tools';
import type { VisibleBinding } from '../../../src/gateway/accounts';
import { forListing, GlobalIdZ, IdemKey } from '../../../src/mcp/schemas';
import { buildServer, READ_ONLY, writeHints, type ToolDeps } from '../../../src/mcp/server';
import { FAKE_IDS } from '../../fakes/fake-entries';
import { createTestDeps, type TestDeps } from '../../fakes/test-deps';
import { encodeGmailMessageId, encodeM365MessageId } from '../../../src/core/ids';
import { panelAccount, panelApps, panelDoc, panelSnapshot, STRONG_KEY } from '../config/helpers';
import { resetSettingsCache } from '../../../src/settings/store';
import { callTool, enveloped, errorOf, harness, readRpc, resetSeam, type Harness } from '../mcp/helpers';

afterEach(resetSeam);

const READS: readonly Family[] = ['mail.read', 'm365.mail.read', 'gmail.mail.read'];
const WRITES: readonly Family[] = ['mail.write', 'm365.mail.read', 'gmail.mail.read'];
const SENDS: readonly Family[] = ['mail.send', 'm365.mail.read', 'gmail.mail.read'];

/** tool → [category, op, targeting, legacy families]. */
const MAPPING: Readonly<Record<string, readonly [string, string, string, readonly Family[]]>> = {
  mail_list_folders: ['mail', 'read', 'fanout', READS],
  mail_search: ['mail', 'read', 'fanout', READS],
  mail_get: ['mail', 'read', 'byId', READS],
  mail_get_attachment: ['mail', 'read', 'byId', READS],
  mail_update: ['mail', 'write', 'account', WRITES],
  mail_draft: ['mail', 'write', 'account', WRITES],
  mail_send: ['mail', 'send', 'account', SENDS],
  calendar_list_calendars: ['calendar', 'read', 'fanout', ['calendar.read']],
  calendar_list_events: ['calendar', 'read', 'fanout', ['calendar.read']],
  calendar_get_event: ['calendar', 'read', 'byId', ['calendar.read']],
  calendar_create_event: ['calendar', 'write', 'account', ['calendar.write']],
  calendar_update_event: ['calendar', 'write', 'account', ['calendar.write']],
  calendar_delete_event: ['calendar', 'write', 'account', ['calendar.write']],
  calendar_respond: ['calendar', 'write', 'account', ['calendar.write']],
  contacts_search: ['contacts', 'read', 'fanout', ['contacts.read']],
  contacts_get: ['contacts', 'read', 'byId', ['contacts.read']],
  contacts_upsert: ['contacts', 'write', 'account', ['contacts.write']],
  contacts_delete: ['contacts', 'write', 'account', ['contacts.write']],
};

/** The 20 tools in registration order. */
const TOOLS_20 = ['account_info', 'accounts_list', ...Object.keys(MAPPING)] as const;

const ALL_OFF: Partial<Env> = {
  CAP_MAIL_READ: 'false', CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false', CAP_CALENDAR_READ: 'false',
  CAP_CALENDAR_WRITE: 'false', CAP_CONTACTS_READ: 'false', CAP_CONTACTS_WRITE: 'false',
};

// ----- the grammar of plan §1, restated independently -----
const v2Message = (m1: string): string => `m2.icloud.${b64urlEncode(m1.slice(3))}`;
const v2Path = (v1: string): string => `${v1[0]}2.icloud.${v1.slice(3)}`;

const MSG_V2 = v2Message(FAKE_IDS.message);
const CONTACT_V2 = v2Path(FAKE_IDS.contact);
const STALE = { code: 'stale_id', reason: 'legacy_format', hint: 'Search again for current ids.' };

const toolDepsOf = (t: TestDeps | Harness): ToolDeps => ({ deps: t.deps, scope: t.scope, nonce: 'abcdEFGH' });

/** tools/list through the library and buildServer, exactly as handler.ts builds it. */
async function listed(t: ToolDeps): Promise<{ name: string; inputSchema: { properties?: Record<string, unknown>; required?: string[] } }[]> {
  const handler = createMcpHandler(() => buildServer(t), { legacy: 'stateless', responseMode: 'json' });
  const res = await handler.fetch(new Request('https://bridge.test/mcp', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
  }));
  const msg = await readRpc(null, res);
  return (msg.result as { tools: never[] }).tools;
}

async function refusal(p: Promise<unknown>): Promise<Record<string, unknown>> {
  try {
    await p;
  } catch (e) {
    if (!(e instanceof BridgeError)) throw e;
    return { code: e.code, ...e.detail };
  }
  throw new Error('expected a refusal');
}

const specs: readonly AnyToolSpec[] = [...MAIL_TOOLS, ...CALENDAR_TOOLS, ...CONTACTS_TOOLS];

describe('the category specs', () => {
  it('are today\'s tools in today\'s order, and each follows the spec rules', () => {
    expect(specs.map((s) => s.name)).toEqual(Object.keys(MAPPING));
    for (const s of specs) expect(specProblem(s), s.name).toBeNull();
  });

  it('each maps to its category, op, targeting and families; write tools are exactly the non-read ops', () => {
    for (const s of specs) {
      expect([s.category, s.op, s.targeting, [...s.legacyFamilies]], s.name).toEqual([...MAPPING[s.name]!.slice(0, 3), [...MAPPING[s.name]![3]]]);
      expect(s.write, s.name).toBe(s.op !== 'read');
      expect(typeof s.description, s.name).toBe('string');
    }
  });

  it('the published input is the spec\'s input with the selectors appended (fan-out: accounts, tags; write: account required)', () => {
    for (const s of specs) {
      const own = Object.keys((s.input as unknown as { shape: Record<string, unknown> }).shape);
      const json = forListing(toolInputSchema(s))['~standard'].jsonSchema.input({ target: 'draft-2020-12' }) as { properties: Record<string, unknown>; required?: string[] };
      const extra = s.targeting === 'fanout' ? ['accounts', 'tags'] : s.targeting === 'account' ? ['account'] : [];
      expect(Object.keys(json.properties), s.name).toEqual([...own, ...extra]);
      expect((json.required ?? []).includes('account'), s.name).toBe(s.targeting === 'account');
      expect(json.properties.cursor === undefined || s.targeting === 'fanout', s.name).toBe(true);
    }
  });
});

describe('specProblem: a spec that breaks the rules is a named problem', () => {
  const base: SingleSpec<{ id: string }, unknown> = {
    name: 'x_get', title: 'x', description: 'x', category: 'contacts', op: 'read', annotations: READ_ONLY, write: false,
    input: z.object({ id: GlobalIdZ('contact') }).strict(), idFields: [{ path: 'id', kind: 'contact' }], outputIds: [],
    legacyFamilies: ['contacts.read'], targeting: 'byId', run: async () => ({}),
  };

  it('accepts a well-formed spec', () => {
    expect(specProblem(base)).toBeNull();
  });

  it('names each mistake', () => {
    expect(specProblem({ ...base, input: z.object({ id: GlobalIdZ('contact') }) })).toMatch(/strict/);
    expect(specProblem({ ...base, input: z.object({ id: GlobalIdZ('contact'), account: z.string() }).strict() })).toMatch(/'account'/);
    expect(specProblem({ ...base, input: z.object({ id: GlobalIdZ('contact'), tags: z.array(z.string()) }).strict() })).toMatch(/'tags'/);
    expect(specProblem({ ...base, write: true })).toMatch(/targeting/);
    expect(specProblem({ ...base, op: 'write', write: true, targeting: 'account', annotations: writeHints({ destructive: false }) })).toBeNull();
    expect(specProblem({ ...base, op: 'write' })).toMatch(/op/);
    expect(specProblem({ ...base, idFields: [{ path: 'ids[]', kind: 'contact' }] })).toMatch(/ids\[\]/);
    expect(specProblem({ ...base, input: z.object({ id: GlobalIdZ('contact'), cursor: z.string().optional() }).strict() })).toMatch(/cursor/);
    expect(specProblem({ ...base, input: z.object({ id: GlobalIdZ('contact'), idempotencyKey: IdemKey }).strict() })).toBeNull();
  });
});

describe('registration', () => {
  it('with every family effective: account_info, accounts_list, then every category tool in order', async () => {
    expect((await listed(toolDepsOf(createTestDeps()))).map((t) => t.name)).toEqual([...TOOLS_20]);
  });

  it('a tool whose family is not effective is not listed; with no family only account_info and accounts_list', async () => {
    const noCalWrite = (await listed(toolDepsOf(createTestDeps({ env: { CAP_CALENDAR_WRITE: 'false' } })))).map((t) => t.name);
    expect(noCalWrite).toEqual(TOOLS_20.filter((n) => MAPPING[n]?.[3][0] !== 'calendar.write'));
    const noMailRead = (await listed(toolDepsOf(createTestDeps({ env: { CAP_MAIL_READ: 'false' } })))).map((t) => t.name);
    expect(noMailRead).toEqual(TOOLS_20.filter((n) => MAPPING[n]?.[3] !== READS));
    expect((await listed(toolDepsOf(createTestDeps({ env: ALL_OFF })))).map((t) => t.name)).toEqual(['account_info', 'accounts_list']);
  });
});

describe('the wrapper\'s order (runToolCore: steps 1-5 and 7-9)', () => {
  it('1: a tool that is not available or unknown → disabled, before anything else', async () => {
    const off = createTestDeps({ env: { CAP_CONTACTS_READ: 'false' } });
    expect((await refusal(runToolCore('contacts_get', { id: FAKE_IDS.contact }, toolDepsOf(off)))).code).toBe('disabled');
    expect((await refusal(runToolCore('no_such_tool', {}, toolDepsOf(off)))).code).toBe('disabled');
    expect(off.egressCalls).toEqual([]);
  });

  it('2 (Δ1): a first-format id or p1 cursor → stale_id before the schema: an unknown field or a bad value beside it does not win', async () => {
    const h = harness();
    const td = toolDepsOf(h);
    expect(await refusal(runToolCore('mail_get', { id: FAKE_IDS.message, extra: 1 }, td))).toEqual({ ...STALE, field: 'id' });
    expect(await refusal(runToolCore('mail_get', { id: 'mo1.AAMkAGI2THVSAAA', maxChars: 'x' }, td))).toEqual({ ...STALE, field: 'id' });
    expect(await refusal(runToolCore('mail_get_attachment', { id: 'mg1.18c2f0a1b2c3d4e5' }, td))).toEqual({ ...STALE, field: 'id' });
    expect(await refusal(runToolCore('mail_search', { cursor: 'p1.eyJrIjoibWFpbCJ9', limit: 999 }, td))).toEqual({ ...STALE, field: 'cursor' });
    expect(await refusal(runToolCore('mail_update', { account: 'icloud', ids: [MSG_V2, FAKE_IDS.message], markRead: true }, td))).toEqual({ ...STALE, field: 'ids.1' });
    expect(await refusal(runToolCore('mail_draft', { subject: 's', body: 'b', replyToId: FAKE_IDS.message }, td))).toEqual({ ...STALE, field: 'replyToId' });
    expect(await refusal(runToolCore('calendar_get_event', { eventId: FAKE_IDS.event }, td))).toEqual({ ...STALE, field: 'eventId' });
    expect(await refusal(runToolCore('calendar_list_events', {
      start: { date: '2026-11-13' }, end: { date: '2026-11-14' }, calendarIds: [FAKE_IDS.calendar],
    }, td))).toEqual({ ...STALE, field: 'calendarIds.0' });
    expect(await refusal(runToolCore('contacts_delete', { id: FAKE_IDS.contact, etag: '"c"' }, td))).toEqual({ ...STALE, field: 'id' });
    expect(await refusal(runToolCore('contacts_search', { cursor: 'p1.AAAA' }, td))).toEqual({ ...STALE, field: 'cursor' });
    // A legacy-looking string outside the declared id fields is just data.
    const r = await runToolCore('mail_search', { subject: 'm1.SU5CT1g.1.1', accounts: ['icloud'] }, td).catch((e: unknown) => e);
    expect(r instanceof BridgeError && r.code === 'stale_id').toBe(false);
    expect(h.fake.calls.filter((c) => c.method !== 'search')).toEqual([]);
    expect(h.state.calls.filter((c) => c.method === 'idemBegin' || c.method === 'recordAudit')).toEqual([]);
  });

  it('2 (Δ4): a read tool given today\'s account → invalid_input{account, unknown_field} with the hint, nothing called', async () => {
    const h = harness();
    const want = { code: 'invalid_input', field: 'account', reason: 'unknown_field', hint: 'Read tools take accounts: [...] (see accounts_list).' };
    expect(await refusal(runToolCore('mail_search', { account: 'icloud' }, toolDepsOf(h)))).toEqual(want);
    expect(await refusal(runToolCore('mail_list_folders', { account: 'm365' }, toolDepsOf(h)))).toEqual(want);
    expect(await refusal(runToolCore('contacts_get', { id: CONTACT_V2, account: 'icloud' }, toolDepsOf(h)))).toEqual(want);
    // A stale id still wins over it (Δ1 first).
    expect(await refusal(runToolCore('mail_get', { id: FAKE_IDS.message, account: 'icloud' }, toolDepsOf(h)))).toEqual({ ...STALE, field: 'id' });
    expect(h.fake.calls).toEqual([]);
  });

  it('3 (Δ5): a write without account → invalid_input{account}; the selectors are refused where they do not belong', async () => {
    const h = harness();
    const td = toolDepsOf(h);
    expect(await refusal(runToolCore('mail_update', { ids: [MSG_V2], markRead: true }, td))).toEqual({ code: 'invalid_input', field: 'account' });
    expect(await refusal(runToolCore('contacts_delete', { id: CONTACT_V2, etag: '"c"' }, td))).toEqual({ code: 'invalid_input', field: 'account' });
    expect(await refusal(runToolCore('mail_update', { account: 'icloud', accounts: ['icloud'], ids: [MSG_V2], markRead: true }, td)))
      .toEqual({ code: 'invalid_input', field: 'accounts', reason: 'unknown_field' });
    expect(await refusal(runToolCore('contacts_get', { id: CONTACT_V2, tags: ['work'] }, td))).toEqual({ code: 'invalid_input', field: 'tags', reason: 'unknown_field' });
    expect(await refusal(runToolCore('mail_search', { accounts: ['Not An Account'] }, td))).toMatchObject({ code: 'invalid_input', field: 'accounts.0' });
    expect(h.fake.calls).toEqual([]);
  });

  it('4: selector errors come from resolution, before any service call', async () => {
    const h = harness();
    const td = toolDepsOf(h);
    expect(await refusal(runToolCore('mail_search', { accounts: ['nobody'] }, td))).toMatchObject({ code: 'invalid_input', field: 'accounts', reason: 'unknown_account' });
    expect(await refusal(runToolCore('mail_update', { account: 'nobody', ids: [MSG_V2], markRead: true }, td))).toMatchObject({ code: 'invalid_input', field: 'account', reason: 'unknown_account' });
    expect(await refusal(runToolCore('mail_search', { tags: ['nosuchtag'] }, td))).toMatchObject({ code: 'invalid_input', reason: 'no_matching_accounts' });
    expect(await refusal(runToolCore('contacts_get', { id: 'c2.nobody.L2NhcmQvMS52Y2Y' }, td))).toMatchObject({ code: 'invalid_input', field: 'id', reason: 'unknown_account' });
    expect(h.fake.calls).toEqual([]);
  });

  it('7-9: ids reach the service in the first format and leave in the second; labels right after id', async () => {
    const h = harness();
    const r = await runToolCore('contacts_get', { id: CONTACT_V2 }, toolDepsOf(h)) as Record<string, unknown>;
    expect(h.fake.callsTo('contacts', 'get').map((c) => c.args[0])).toEqual([FAKE_IDS.contact]);
    expect(Object.keys(r).slice(0, 3)).toEqual(['id', 'account', 'tags']);
    expect(r.id).toBe(CONTACT_V2);
    expect(r.account).toBe('icloud');
    expect(Array.isArray(r.tags)).toBe(true);
    const m = await runToolCore('mail_get', { id: MSG_V2 }, toolDepsOf(h)) as Record<string, unknown>;
    expect(h.fake.callsTo('mail', 'get').map((c) => c.args[0])).toEqual([FAKE_IDS.message]);
    expect(Object.keys(m).slice(0, 3)).toEqual(['id', 'account', 'tags']);
    expect(m.id).toBe(MSG_V2);
  });

  it('fan-out results: {items, sources, partial, nextCursor}; every item labelled', async () => {
    const h = harness();
    const r = await runToolCore('contacts_search', { query: 'a' }, toolDepsOf(h)) as Record<string, unknown>;
    expect(Object.keys(r).slice(0, 4)).toEqual(['items', 'sources', 'partial', 'nextCursor']);
    const items = r.items as Record<string, unknown>[];
    for (const it of items) {
      expect(Object.keys(it).slice(0, 3)).toEqual(['id', 'account', 'tags']);
      expect(String(it.id)).toMatch(/^c2\.icloud\./);
    }
    expect((r.sources as { account: string }[]).map((s) => s.account)).toEqual(['icloud']);
    expect(r.partial).toBe(false);
  });
});

describe('steps 8 and 9 in isolation', () => {
  const vb = { account: 'school', label: 'School', tags: ['school', 'kids'], address: null, category: 'mail' } as unknown as VisibleBinding;

  it('label: account (and tags) right after id, else first; labels already present are replaced by the binding\'s', () => {
    expect(Object.entries(label({ id: 'x', a: 1, unsubscribe: {} }, vb, true) as object)).toEqual([
      ['id', 'x'], ['account', 'school'], ['tags', ['school', 'kids']], ['a', 1], ['unsubscribe', {}],
    ]);
    expect(Object.entries(label({ a: 1 }, vb, false) as object)).toEqual([['account', 'school'], ['a', 1]]);
    const forged = label({ id: 'x', account: 'icloud', tags: ['personal'] }, vb, true) as Record<string, unknown>;
    expect(forged).toEqual({ id: 'x', account: 'school', tags: ['school', 'kids'] });
    expect(label(null, vb, true)).toBeNull();
    expect(label([1], vb, true)).toEqual([1]);
  });

  it('encodeOutputIds rewrites only the declared paths, keeps key order and nulls, and copies instead of mutating', () => {
    const spec = { ...MAIL_TOOLS.find((s) => s.name === 'mail_update')!, outputIds: [{ path: 'results[].id', kind: 'message' as const }, { path: 'results[].newId', kind: 'message' as const }] };
    const inner = { results: [{ id: FAKE_IDS.message, ok: true, newId: null, error: null }], removeTo: 'archive' };
    const out = encodeOutputIds(spec, inner, 'icloud') as typeof inner;
    expect(out).toEqual({ results: [{ id: MSG_V2, ok: true, newId: null, error: null }], removeTo: 'archive' });
    expect(inner.results[0]!.id).toBe(FAKE_IDS.message);
  });
});

describe('steps 6 and 10: idempotency and audit of writes', () => {
  it('idempotency keys: tool:key for icloud (today\'s), tool:<account>:key otherwise; none without a key', () => {
    expect(idemKeyFor('mail_update', 'icloud', { idempotencyKey: 'key-12345678' })).toBe('mail_update:key-12345678');
    expect(idemKeyFor('mail_update', 'fastmail', { idempotencyKey: 'key-12345678' })).toBe('mail_update:fastmail:key-12345678');
    expect(idemKeyFor('mail_update', 'icloud', {})).toBeUndefined();
  });

  it('an icloud write: today\'s key and fingerprint (first-format ids, no account), today\'s audit row; a replay gives the same result', async () => {
    const h = harness();
    const args = { account: 'icloud', ids: [MSG_V2], markRead: true, idempotencyKey: 'key-12345678' };
    const first = enveloped(await callTool(h, 'mail_update', args)).result;
    const today = { ids: [FAKE_IDS.message], markRead: true, idempotencyKey: 'key-12345678' };
    const begun = h.state.calls.filter((c) => c.method === 'idemBegin').map((c) => c.args);
    expect(begun).toEqual([['mail_update:key-12345678', 'mail_update', await sha256Hex(canonicalJson(today, ['idempotencyKey']))]]);
    expect(h.fake.callsTo('mail', 'update').map((c) => c.args[0])).toEqual([{ ids: [FAKE_IDS.message], markRead: true }]);
    expect(Object.keys(first)[0]).toBe('account');
    expect(first.account).toBe('icloud');
    expect(first.tags).toBeUndefined();
    expect(first.results[0].id).toBe(MSG_V2);
    const replay = enveloped(await callTool(h, 'mail_update', args)).result;
    expect(replay).toEqual(first);
    expect(h.fake.callsTo('mail', 'update')).toHaveLength(1);
    const rows = h.state.calls.filter((c) => c.method === 'recordAudit').map((c) => c.args[0] as Record<string, unknown>);
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(Reflect.ownKeys(row)).toEqual(['cid', 'tool', 'outcome', 'targets', 'decision']);
      expect(row.targets).toEqual([FAKE_IDS.message]);
    }
  });

  it('a write that ran but whose result cannot be encoded is outcome_unknown{result_unavailable}, audited once, and a replay with the same key answers the same without running the write again', async () => {
    const h = harness();
    // A first-format id the second-format encoder refuses: the write has happened, the presentation step throws.
    h.fake.mail.impl.update = async (r) => ({ results: r.ids.map((id) => ({ id, ok: true, newId: 'not-a-message-id', error: null })) });
    const args = { account: 'icloud', ids: [MSG_V2], markRead: true, idempotencyKey: 'key-12345678' };
    const first = errorOf(await callTool(h, 'mail_update', args));
    expect(first.code).toBe('outcome_unknown');
    expect(first.reason).toBe('result_unavailable');
    expect(first.retryable).toBe(false);
    expect(h.fake.callsTo('mail', 'update')).toHaveLength(1);
    const rows = () => h.state.calls.filter((c) => c.method === 'recordAudit').map((c) => c.args[0] as Record<string, unknown>);
    expect(rows().map((r) => r.outcome)).toEqual(['ok']);
    const replay = errorOf(await callTool(h, 'mail_update', args));
    expect(replay.code).toBe('outcome_unknown');
    expect(replay.reason).toBe('result_unavailable');
    expect(h.fake.callsTo('mail', 'update')).toHaveLength(1);
    expect(rows()).toHaveLength(2);
  });

  it('a refused write is audited as today\'s fixed row (no targets, no account)', async () => {
    const h = harness();
    errorOf(await callTool(h, 'mail_update', { account: 'icloud', ids: [FAKE_IDS.message], markRead: true }));
    errorOf(await callTool(h, 'mail_update', { ids: [MSG_V2], markRead: true }));
    const rows = h.state.calls.filter((c) => c.method === 'recordAudit').map((c) => c.args[0] as Record<string, unknown>);
    expect(rows.map((r) => [r.outcome, r.targets])).toEqual([['stale_id', []], ['invalid_input', []]]);
    for (const r of rows) expect(Object.hasOwn(r, 'account')).toBe(false);
    expect(h.state.calls.filter((c) => c.method === 'idemBegin')).toEqual([]);
  });
});

describe('step 1 at call time (a client with a stale tool list): the W3 reason when the category is visible but no binding has the op', () => {
  const READONLY = { version: 1, tags: { personal: { policy: { readOnly: true } }, work: {} }, accounts: [] };
  const WRITE_OFF = {
    version: 1, tags: { personal: {} },
    accounts: [{
      id: 'icloud', label: 'iCloud', tags: ['personal'], address: 'owner@icloud.com',
      auth: { kind: 'password', username: 'declared-login@icloud.com', secret: 'APPLE_APP_PASSWORD' },
      services: { mail: { connector: 'icloud-mail', ops: { read: true, write: false } } },
    }],
  };
  afterEach(() => { __setGatewayConfigForTest(null); });

  it('read-only binding → disabled{read_only}; op switched off → disabled{op_disabled}; no visible binding → bare disabled; nothing called', async () => {
    const write = { account: 'icloud', ids: [MSG_V2], markRead: true };
    __setGatewayConfigForTest(READONLY as never);
    const ro = createTestDeps();
    expect(await refusal(runToolCore('mail_update', write, toolDepsOf(ro)))).toEqual({ code: 'disabled', reason: 'read_only' });
    expect(await refusal(runToolCore('contacts_delete', { account: 'icloud', id: CONTACT_V2, etag: '"c"' }, toolDepsOf(ro)))).toEqual({ code: 'disabled', reason: 'read_only' });
    __setGatewayConfigForTest(WRITE_OFF as never);
    const off = createTestDeps();
    expect(await refusal(runToolCore('mail_update', write, toolDepsOf(off)))).toEqual({ code: 'disabled', reason: 'op_disabled' });
    __setGatewayConfigForTest(null);
    const none = createTestDeps();
    expect(await refusal(runToolCore('mail_update', write, { ...toolDepsOf(none), grant: { tags: ['no-such-tag'] } }))).toEqual({ code: 'disabled' });
    for (const d of [ro, off, none]) {
      expect(d.egressCalls).toEqual([]);
      expect(d.state.calls).toEqual([]);
    }
  });
});

describe('Run 2 S2: Google and Microsoft accounts, one entry per account', () => {
  const GRAPH_ID = 'AAMkAGI2THVSAAA=';
  const GMAIL_ID = '18c2f0a1b2c3d4e5';
  const MO1 = encodeM365MessageId(GRAPH_ID);
  const MG1 = encodeGmailMessageId(GMAIL_ID);
  /** The grammar of plan §1, restated: a Graph id's payload is today's mo1 payload; a Gmail id's is b64url(hex). */
  const v2Graph = (account: string): string => `m2.${account}.${MO1.slice(4)}`;
  const v2Gmail = (account: string): string => `m2.${account}.${b64urlEncode(GMAIL_ID)}`;

  /**
   * A harness with two Microsoft accounts (`work`, `lab`) and one Google account (`home`), all switches on (`over` applied):
   * the document is STORED (the /mcp handler loads it per request, as live) and the harness's Config is overlaid with it too
   * (runToolCore and buildServer, which skip the handler). The isolate's settings cache is reset first.
   */
  async function restHarness(over: Parameters<typeof panelAccount>[2] = {}): Promise<Harness> {
    resetSettingsCache();
    const h = harness({ env: { LINKED_TOKEN_KEY: STRONG_KEY } as Partial<Env> });
    const doc = panelDoc({ apps: await panelApps(), accounts: [panelAccount('work', 'ms', over), panelAccount('lab', 'ms', over), panelAccount('home', 'google', over)] });
    await h.state.settingsApply(0, JSON.stringify(doc), 'seed', null);
    h.deps.cfg = withSettings(h.deps.cfg, panelSnapshot(doc));
    return h;
  }
  afterEach(() => resetSettingsCache());

  it('a by-id read reaches the entry of the id\'s account with the legacy id of its kind; the result id names that account', async () => {
    const h = await restHarness();
    const work = h.fake.restAccount('graph', 'work');
    const r = await runToolCore('mail_get', { id: v2Graph('work') }, toolDepsOf(h)) as Record<string, unknown>;
    expect(h.fake.callsTo('m365', 'get', 'work').map((c) => c.args[0])).toEqual([MO1]);
    expect(r.id).toBe(v2Graph('work'));
    expect(r.account).toBe('work');
    expect(r.tags).toEqual(['work']);
    // `lab` has no own fake: the Microsoft group fake serves it; `work`'s fake is not called for it.
    await runToolCore('mail_get', { id: v2Graph('lab') }, toolDepsOf(h));
    expect(h.fake.callsTo('m365', 'get').filter((c) => c.account === undefined).map((c) => c.args[0])).toEqual([MO1]);
    expect(work.impl).toEqual({});
    const g = await runToolCore('mail_get', { id: v2Gmail('home') }, toolDepsOf(h)) as Record<string, unknown>;
    expect(h.fake.callsTo('gmail', 'get').map((c) => c.args[0])).toEqual([MG1]);
    expect(g.id).toBe(v2Gmail('home'));
  });

  it('a fan-out reaches one entry per account, each item labelled with its own account', async () => {
    const h = await restHarness();
    h.fake.restAccount('graph', 'work');
    h.fake.restAccount('graph', 'lab');
    const r = await runToolCore('mail_list_folders', { accounts: ['work', 'lab'] }, toolDepsOf(h)) as { items: { id: string; account: string }[]; sources: { account: string }[] };
    expect(r.sources.map((x) => x.account)).toEqual(['work', 'lab']);
    expect(h.fake.callsTo('m365', 'listFolders', 'work')).toHaveLength(1);
    expect(h.fake.callsTo('m365', 'listFolders', 'lab')).toHaveLength(1);
    for (const it of r.items) expect(it.id.startsWith(`f2.${it.account}.`), it.id).toBe(true);
  });

  it('writes are listed and callable for a REST account exactly when its switches allow; keys are tool:<account>:key', async () => {
    const h = await restHarness();
    expect((await listed(toolDepsOf(h))).map((t) => t.name)).toEqual([...TOOLS_20]);
    const args = { account: 'work', ids: [v2Graph('work')], markRead: true, idempotencyKey: 'key-12345678' };
    const r = enveloped(await callTool(h, 'mail_update', args)).result;
    expect(h.fake.callsTo('m365', 'update').map((c) => c.args[0])).toEqual([{ ids: [MO1], markRead: true }]);
    expect(r.results[0].id).toBe(v2Graph('work'));
    expect(h.state.calls.filter((c) => c.method === 'idemBegin').map((c) => c.args[0])).toEqual(['mail_update:work:key-12345678']);
    // A Gmail id in a Microsoft account's write is another account's id.
    expect(errorOf(await callTool(h, 'mail_update', { account: 'work', ids: [v2Gmail('home')], markRead: true }))).toMatchObject({ reason: 'cross_account_reference' });
    // Read-only switches: the write tools are not listed for these accounts (iCloud still lists them) and are refused at call time.
    const ro = await restHarness({ readOnly: true });
    expect(errorOf(await callTool(ro, 'mail_update', { account: 'work', ids: [v2Graph('work')], markRead: true }))).toMatchObject({ code: 'disabled', reason: 'read_only' });
    expect(ro.fake.callsTo('m365', 'update')).toEqual([]);
  });
});
