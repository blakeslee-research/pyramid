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
import { encodePathId } from '../../../src/core/ids';
import { encodeGlobalId } from '../../../src/gateway/ids';
import { ICLOUD_PASSWORD_HINT, PASSWORD_MISSING_HINT, PROVIDER_HINT } from '../../../src/gateway/tools';
import type { ProviderAccountDef } from '../../../src/settings/provider-doc';
import { FakeDav } from '../../fakes/fake-dav';
import {
  createProviderWorld, DAV_HOST, MAIL_HOST, PANEL_ICLOUD_PASSWORD, PROVIDER_ADDRESS, PROVIDER_DAV, PROVIDER_PASSWORD, providerDef, providerSeed, SMTP_HOST,
  type ProviderWorld,
} from '../../fakes/fake-providers';
import { TEST_PASSWORD } from '../../fakes/test-deps';

afterEach(resetSeam);

const READS: readonly Family[] = ['mail.read', 'm365.mail.read', 'gmail.mail.read', 'other.mail.read'];
const WRITES: readonly Family[] = ['mail.write', 'm365.mail.read', 'gmail.mail.read', 'other.mail.read'];
const SENDS: readonly Family[] = ['mail.send', 'm365.mail.read', 'gmail.mail.read', 'other.mail.read'];

/** tool → [category, op, targeting, legacy families]. */
const MAPPING: Readonly<Record<string, readonly [string, string, string, readonly Family[]]>> = {
  mail_list_folders: ['mail', 'read', 'fanout', READS],
  mail_search: ['mail', 'read', 'fanout', READS],
  mail_get: ['mail', 'read', 'byId', READS],
  mail_get_attachment: ['mail', 'read', 'byId', READS],
  mail_update: ['mail', 'write', 'account', WRITES],
  mail_draft: ['mail', 'write', 'account', WRITES],
  mail_send: ['mail', 'send', 'account', SENDS],
  calendar_list_calendars: ['calendar', 'read', 'fanout', ['calendar.read', 'other.calendar.read']],
  calendar_list_events: ['calendar', 'read', 'fanout', ['calendar.read', 'other.calendar.read']],
  calendar_get_event: ['calendar', 'read', 'byId', ['calendar.read', 'other.calendar.read']],
  calendar_create_event: ['calendar', 'write', 'account', ['calendar.write', 'other.calendar.read']],
  calendar_update_event: ['calendar', 'write', 'account', ['calendar.write', 'other.calendar.read']],
  calendar_delete_event: ['calendar', 'write', 'account', ['calendar.write', 'other.calendar.read']],
  calendar_respond: ['calendar', 'write', 'account', ['calendar.write', 'other.calendar.read']],
  contacts_search: ['contacts', 'read', 'fanout', ['contacts.read', 'other.contacts.read']],
  contacts_get: ['contacts', 'read', 'byId', ['contacts.read', 'other.contacts.read']],
  contacts_upsert: ['contacts', 'write', 'account', ['contacts.write', 'other.contacts.read']],
  contacts_delete: ['contacts', 'write', 'account', ['contacts.write', 'other.contacts.read']],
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

// =====================================================================================================================
// S5a: accounts at other providers

describe('S5a: what a provider account changes in the listing', () => {
  const ALONE: Partial<Env> = { APPLE_APP_PASSWORD: undefined };

  it('none stored: the listing, texts and schemas are what they were; with one they are the very same, whatever it offers', async () => {
    const before = await listed(toolDepsOf(createTestDeps()));
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail', def: PROVIDER_DAV }] });
    expect(await listed({ deps: w.deps, scope: w.scope, nonce: 'abcdEFGH' })).toEqual(before);
  });

  it('without iCloud the tools of the services it has are listed, and no others', async () => {
    const names = async (def: Partial<ProviderAccountDef>): Promise<string[]> => {
      const w = await createProviderWorld({ accounts: [{ id: 'fastmail', def }], env: ALONE });
      return (await listed({ deps: w.deps, scope: w.scope, nonce: 'abcdEFGH' })).map((t) => t.name).slice(2);
    };
    expect(await names({})).toEqual(Object.keys(MAPPING).filter((n) => MAPPING[n]![0] === 'mail'));
    expect(await names({ mail: null, calendar: PROVIDER_DAV.calendar })).toEqual(Object.keys(MAPPING).filter((n) => MAPPING[n]![0] === 'calendar'));
    expect(await names({ mail: null, contacts: { ...PROVIDER_DAV.contacts!, ops: { read: true, write: false } } })).toEqual(['contacts_search', 'contacts_get']);
    expect(await names({ enabled: false })).toEqual([]);
  });
});

/**
 * THE CANARY (the main risk of S5a): the category code takes identity and credential from ONE Config, and a call site that read
 * the request's instead of the account's would act as iCloud with another account's data. iCloud is configured here with an
 * address, user names, folder names, a shared calendar and TWO passwords no provider account has; then EVERY category tool runs
 * for a provider account through the real layers down to the last I/O call, and none of them may be found in anything sent,
 * answered, logged or used as a storage key.
 */
describe('S5a canary: every category tool for a provider account, and nothing of iCloud in any of them', () => {
  const ICLOUD: Partial<Env> = {
    MAIL_ADDRESS: 'canary-mail@icloud.com', IMAP_USERNAME: 'canary-imap', DAV_USERNAME: 'canary-dav@icloud.com', APPLE_APP_PASSWORD: 'canary-worker-secret',
    MAILBOX_OVERRIDES: '{"sent":"Canary Sent","drafts":"Canary Drafts","archive":"Canary Archive"}', CALENDAR_WRITE_SHARED: 'k1.Y2FuYXJ5LWNhbA',
    OUTBOUND_ALLOWLIST: 'friend@example.org',
  };
  const PANEL_PW = 'canary-panel-password';
  const CANARY = /canary|icloud\.com|mail\.me\.com/i;
  const CAL = '/remote.php/dav/calendars/owner/work/';
  const invite = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//x//EN', 'BEGIN:VEVENT', 'UID:inv-1', 'DTSTAMP:20270101T000000Z', 'DTSTART:20270110T090000Z',
    'DTEND:20270110T100000Z', 'SUMMARY:Planning', 'ORGANIZER:mailto:friend@example.org', `ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:${PROVIDER_ADDRESS}`,
    'END:VEVENT', 'END:VCALENDAR', ''].join('\r\n');

  it('all 18 tools', async () => {
    const dav = FakeDav.generic('nextcloud', { user: PROVIDER_ADDRESS, password: PROVIDER_PASSWORD });
    dav.addCalendar(CAL, { displayname: 'Work' });
    dav.putResource(`${CAL}inv-1.ics`, invite);
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail', def: PROVIDER_DAV }], env: ICLOUD, icloudPassword: PANEL_PW, dav: { [DAV_HOST]: dav.fetch } });
    const td: ToolDeps = { deps: w.deps, scope: w.scope, nonce: 'abcdEFGH' };
    const seen: unknown[] = [];
    const ran = new Set<string>();
    const run = async (name: string, args: Record<string, unknown>): Promise<Record<string, never>> => {
      ran.add(name);
      const spec = specs.find((s) => s.name === name)!;
      const selector = spec.targeting === 'fanout' ? { accounts: ['fastmail'] } : spec.targeting === 'account' ? { account: 'fastmail' } : {};
      const r = await runToolCore(name, { ...args, ...selector }, td, { sctx: w.sctx });
      seen.push([name, r]);
      return r as Record<string, never>;
    };
    const itemsOf = (r: Record<string, unknown>): Record<string, string>[] => r.items as Record<string, string>[];

    // Mail.
    const folders = itemsOf(await run('mail_list_folders', {}));
    expect(folders.map((f) => [f.name, f.role]).slice(0, 3)).toEqual([['INBOX', 'inbox'], ['Sent', 'sent'], ['Drafts', 'drafts']]);
    const mail = itemsOf(await run('mail_search', { includeSnippets: true }));
    expect(mail).toHaveLength(2);
    expect((await run('mail_get', { id: mail[0]!.id })).account).toBe('fastmail');
    const noAttachment = await refusal(run('mail_get_attachment', { id: mail[0]!.id, index: 0 }));
    seen.push(noAttachment);
    expect(noAttachment.code).toBe('not_found');
    await run('mail_update', { ids: [mail[1]!.id], markRead: true, remove: true });
    await run('mail_draft', { to: ['someone@example.net'], subject: 'Draft', body: 'x', replyToId: mail[0]!.id });
    const sent = await run('mail_send', { to: ['friend@example.org'], subject: 'Hello', body: 'x' });
    expect(sent).toMatchObject({ disposition: 'sent', sentCopySaved: true, outcome: 'Sent from Fastmail.' });
    const { smtp, imap } = w.at('fastmail');
    expect(smtp.mails).toMatchObject([{ user: PROVIDER_ADDRESS, from: PROVIDER_ADDRESS, recipients: ['friend@example.org'] }]);
    seen.push(smtp.mails, imap.commands(), imap.messages('Sent'), imap.messages('Drafts'), imap.messages('Archive'));
    expect([imap.messages('Sent')!.length, imap.messages('Drafts')!.length, imap.messages('Archive')!.length]).toEqual([1, 1, 1]);

    // Calendar.
    const cals = itemsOf(await run('calendar_list_calendars', {}));
    expect(cals.map((c) => c.id)).toEqual([encodeGlobalId('calendar', 'fastmail', encodePathId('k1', CAL))]);
    await run('calendar_list_events', { start: { date: '2027-01-01' }, end: { date: '2027-01-31' } });
    const made = await run('calendar_create_event', { calendarId: cals[0]!.id, summary: 'Review', start: { dateTime: '2027-01-20T10:00:00Z' }, end: { dateTime: '2027-01-20T11:00:00Z' },
      attendees: [{ email: 'friend@example.org' }] });
    const event = await run('calendar_get_event', { eventId: made.eventId });
    const changed = await run('calendar_update_event', { eventId: made.eventId, etag: event.etag, scope: 'all', changes: { summary: 'Review 2' } });
    await run('calendar_delete_event', { eventId: made.eventId, etag: changed.etag, scope: 'all' });
    const inv = encodeGlobalId('event', 'fastmail', encodePathId('e1', `${CAL}inv-1.ics`));
    const asked = await run('calendar_get_event', { eventId: inv });
    const answered = await run('calendar_respond', { eventId: inv, etag: asked.etag, response: 'accepted' });
    // Another provider's account is promised nothing that only iCloud is known to do, and no Apple program is named.
    expect(made.outcome).toBe('Created in Fastmail. Whether the 1 allowlisted attendee(s) are emailed invitations or updates depends on the calendar server of this account.');
    expect(answered.outcome).toBe('Response saved in Fastmail. Whether the organizer is notified depends on the calendar server of this account.');
    expect(JSON.stringify(seen)).not.toContain('Apple');

    // Contacts.
    const card = await run('contacts_upsert', { fields: { fullName: 'Pat Example', emails: [{ value: 'pat@example.org' }] } });
    await run('contacts_search', { query: 'pat' });
    const got = await run('contacts_get', { id: card.id });
    await run('contacts_delete', { id: card.id, etag: got.etag });

    expect([...ran].sort()).toEqual(specs.map((s) => s.name).sort());

    // Where it went and as whom.
    const smtpUp = { hostname: SMTP_HOST, port: 465, secureTransport: 'on' };
    for (const c of w.connects) expect([{ hostname: MAIL_HOST, port: 993, secureTransport: 'on' }, smtpUp]).toContainEqual(c);
    expect(imap.logins.every((l) => l.ok && l.user === PROVIDER_ADDRESS)).toBe(true);
    expect(smtp.logins).toEqual([{ user: PROVIDER_ADDRESS, ok: true }]);
    expect(w.fetches.length).toBeGreaterThan(10);
    for (const f of w.fetches) expect([f.host, f.authorization]).toEqual([DAV_HOST, `Basic ${btoa(`${PROVIDER_ADDRESS}:${PROVIDER_PASSWORD}`)}`]);
    // The organizer and the answer are this account's.
    const puts = w.fetches.filter((f) => f.method === 'PUT').map((f) => f.body.replace(/\r\n[ \t]/g, ''));
    expect(puts.some((b) => /ORGANIZER[^\r\n]*mailto:alice@example\.org/i.test(b))).toBe(true);
    expect(puts.some((b) => /ATTENDEE[^\r\n]*PARTSTAT=ACCEPTED[^\r\n]*mailto:alice@example\.org/i.test(b))).toBe(true);

    // Nothing of iCloud, anywhere.
    const all = JSON.stringify([seen, w.fetches.map((f) => [f.url, f.body]), w.connects, w.logs, w.state.calls.filter((c) => c.method !== 'secretGet').map((c) => [c.method, c.args])],
      (_k, v: unknown) => (v instanceof Uint8Array ? new TextDecoder().decode(v) : v));
    expect(all.match(CANARY)?.[0] ?? null).toBeNull();
    // Nor either account's password, sealed names aside; and no storage key of iCloud's was touched.
    for (const pw of [PROVIDER_PASSWORD, btoa(`\0${PROVIDER_ADDRESS}\0${PROVIDER_PASSWORD}`)]) expect(all).not.toContain(pw);
    const keys = w.state.calls.map((c) => String(c.args[0]));
    for (const k of ['imap', 'smtp', 'imap-logins', 'mail:folders', 'dav:caldav', 'dav:carddav', 'send', 'drafts', 'mail-updates', 'calendar-writes', 'contact-writes', 'deletes', 'icloud']) {
      expect(keys, k).not.toContain(k);
    }
    const secrets = w.state.calls.filter((c) => c.method === 'secretGet').map((c) => String(c.args[0]));
    expect([...new Set(secrets)]).toEqual([w.at('fastmail').def.passwordRef]);
  });
});

/**
 * THE CANARY THE OTHER WAY: a provider account is stored, with marked server names, user name, addresses, folder names, shared
 * calendar and password, and EVERY category tool runs for iCloud. Nothing of the provider account may be found in anything sent,
 * answered, logged or used as a storage key: the iCloud calls are what they are without it.
 */
describe('S5a canary: every category tool for iCloud beside a stored provider account, and nothing of that account in any of them', () => {
  const PROVIDER_PW = 'provmark-password-do-not-log';
  const SHARED = encodePathId('k1', '/provmark-shared/');
  const STORED: Partial<ProviderAccountDef> = {
    label: 'Provmark', address: 'provmark@provmark.example', aliases: ['provmark-alias@provmark.example'], user: 'provmark-user',
    mail: { imapHost: 'imap.provmark.example', smtpHost: 'smtp.provmark.example', smtpPort: 465, ops: { read: true, write: true, send: true },
      folders: { sent: 'Provmark Sent', drafts: 'Provmark Drafts', archive: 'Provmark Archive' }, serverSavesSent: false },
    calendar: { root: 'https://dav.provmark.example/', hosts: ['p1.provmark.example'], ops: { read: true, write: true }, shared: [SHARED] },
    contacts: { root: 'https://dav.provmark.example/', hosts: [], ops: { read: true, write: true }, book: '/provmark-book/' },
    outboundAllowlist: ['provmark-friend@provmark.example'],
  };

  it('all 18 tools', async () => {
    const dav = FakeDav.icloud();
    const CAL = `${dav.calendarHomePath}work/`;
    dav.addCalendar(CAL, { displayname: 'Work' });
    dav.putResource(`${CAL}inv-1.ics`, ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//x//EN', 'BEGIN:VEVENT', 'UID:inv-1', 'DTSTAMP:20270101T000000Z',
      'DTSTART:20270110T090000Z', 'DTEND:20270110T100000Z', 'SUMMARY:Planning', 'ORGANIZER:mailto:friend@example.org',
      'ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:owner@icloud.com', 'END:VEVENT', 'END:VCALENDAR', ''].join('\r\n'));
    const w = await createProviderWorld({
      accounts: [{ id: 'provmark', def: STORED, password: PROVIDER_PW }], icloud: { seed: providerSeed(), password: TEST_PASSWORD },
      dav: Object.fromEntries(['caldav.icloud.com', 'contacts.icloud.com', dav.calHost, dav.cardHost].map((h) => [h, dav.fetch])),
    });
    expect(w.cfg.panel?.view.providers?.accounts.map((a) => a.id)).toEqual(['provmark']);
    const td: ToolDeps = { deps: w.deps, scope: w.scope, nonce: 'abcdEFGH' };
    const seen: unknown[] = [];
    const ran = new Set<string>();
    const run = async (name: string, args: Record<string, unknown>): Promise<Record<string, never>> => {
      ran.add(name);
      const spec = specs.find((s) => s.name === name)!;
      const selector = spec.targeting === 'fanout' ? { accounts: ['icloud'] } : spec.targeting === 'account' ? { account: 'icloud' } : {};
      const r = await runToolCore(name, { ...args, ...selector }, td, { sctx: w.sctx });
      seen.push([name, r]);
      return r as Record<string, never>;
    };
    const itemsOf = (r: Record<string, unknown>): Record<string, string>[] => r.items as Record<string, string>[];

    // Mail.
    await run('mail_list_folders', {});
    const mail = itemsOf(await run('mail_search', { includeSnippets: true }));
    expect(mail).toHaveLength(2);
    await run('mail_get', { id: mail[0]!.id });
    const noAttachment = await refusal(run('mail_get_attachment', { id: mail[0]!.id, index: 0 }));
    seen.push(noAttachment);
    expect(noAttachment.code).toBe('not_found');
    await run('mail_update', { ids: [mail[1]!.id], markRead: true, remove: true });
    await run('mail_draft', { to: ['someone@example.net'], subject: 'Draft', body: 'x', replyToId: mail[0]!.id });
    expect(await run('mail_send', { to: ['friend@example.org'], subject: 'Hello', body: 'x' })).toMatchObject({ disposition: 'sent' });

    // Calendar.
    const cals = itemsOf(await run('calendar_list_calendars', {}));
    const work = cals.find((c) => c.name === 'Work')!;
    await run('calendar_list_events', { start: { date: '2027-01-01' }, end: { date: '2027-01-31' } });
    const made = await run('calendar_create_event', { calendarId: work.id, summary: 'Review', start: { dateTime: '2027-01-20T10:00:00Z' },
      end: { dateTime: '2027-01-20T11:00:00Z' }, attendees: [{ email: 'friend@example.org' }] });
    expect(made.outcome).toBe('Created in iCloud. iCloud will email invitations or updates to 1 allowlisted attendee(s).');
    const event = await run('calendar_get_event', { eventId: made.eventId });
    const changed = await run('calendar_update_event', { eventId: made.eventId, etag: event.etag, scope: 'all', changes: { summary: 'Review 2' } });
    await run('calendar_delete_event', { eventId: made.eventId, etag: changed.etag, scope: 'all' });
    const inv = encodeGlobalId('event', 'icloud', encodePathId('e1', `${CAL}inv-1.ics`));
    const asked = await run('calendar_get_event', { eventId: inv });
    await run('calendar_respond', { eventId: inv, etag: asked.etag, response: 'accepted' });

    // Contacts.
    const card = await run('contacts_upsert', { fields: { fullName: 'Pat Example', emails: [{ value: 'pat@example.org' }] } });
    await run('contacts_search', { query: 'pat' });
    const got = await run('contacts_get', { id: card.id });
    await run('contacts_delete', { id: card.id, etag: got.etag });

    expect([...ran].sort()).toEqual(specs.map((s) => s.name).sort());

    // iCloud's servers only, as iCloud's users.
    for (const c of w.connects) {
      expect([{ hostname: 'imap.mail.me.com', port: 993, secureTransport: 'on' }, { hostname: 'smtp.mail.me.com', port: 587, secureTransport: 'starttls' }]).toContainEqual(c);
    }
    expect(w.fetches.length).toBeGreaterThan(10);
    for (const f of w.fetches) {
      expect(f.host).toMatch(/(^|-)(caldav|contacts)\.icloud\.com$/);
      expect(f.authorization).toBe(`Basic ${btoa(`owner@example.com:${TEST_PASSWORD}`)}`);
    }
    const { smtp: theirSmtp, imap: theirImap } = w.at('provmark');
    expect([theirSmtp.connections, theirSmtp.logins, theirImap.logins]).toEqual([0, [], []]);

    // Nothing of the provider account, anywhere.
    const all = JSON.stringify([seen, w.fetches.map((f) => [f.url, f.body]), w.connects, w.logs, w.state.calls.map((c) => [c.method, c.args]),
      w.icloud!.logins, w.icloudSmtp!.logins, w.icloudSmtp!.mails, w.icloud!.commands()],
    (_k, v: unknown) => (v instanceof Uint8Array ? new TextDecoder().decode(v) : v));
    expect(all.match(/provmark/i)?.[0] ?? null).toBeNull();
    for (const v of [SHARED, btoa(PROVIDER_PW), btoa(`\0provmark-user\0${PROVIDER_PW}`), btoa(`provmark-user:${PROVIDER_PW}`)]) expect(all).not.toContain(v);
  });
});

describe('S5a: the hints of a provider account\'s errors, and of iCloud with a panel password', () => {
  const search = (w: ProviderWorld, accounts: string[]): Promise<unknown> => runToolCore('mail_search', { accounts }, { deps: w.deps, scope: w.scope, nonce: 'abcdEFGH' }, { sctx: w.sctx });

  it('a refused password, an open breaker, a server that is down and a missing password each say where to look; a single write too', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail', serverPassword: 'something else' }, { id: 'keyless', password: null, def: { address: 'k@example.org', user: 'k@example.org' } }] });
    expect(await refusal(search(w, ['fastmail']))).toEqual({ code: 'upstream_auth_failed', hint: PROVIDER_HINT });
    for (let i = 0; i < 2; i++) await refusal(search(w, ['fastmail']));
    expect(await refusal(search(w, ['fastmail']))).toEqual({ code: 'circuit_open', hint: PROVIDER_HINT });
    expect(await refusal(search(w, ['keyless']))).toEqual({ code: 'disabled', reason: 'account_password_missing', hint: PASSWORD_MISSING_HINT });
    expect(await refusal(runToolCore('mail_draft', { account: 'keyless', to: ['x@example.net'], subject: 's', body: 'b' }, { deps: w.deps, scope: w.scope, nonce: 'abcdEFGH' }, { sctx: w.sctx })))
      .toEqual({ code: 'disabled', reason: 'account_password_missing', hint: PASSWORD_MISSING_HINT });
    // The account's own errors, not other ones: an input error carries no such hint.
    expect(await refusal(runToolCore('mail_search', { accounts: ['fastmail'], folder: 'x', since: '2026-13-40' }, { deps: w.deps, scope: w.scope, nonce: 'abcdEFGH' }, { sctx: w.sctx }))).not.toHaveProperty('hint');
  });

  it('in a fan-out the hint stands in that account\'s source', async () => {
    const w = await createProviderWorld({ accounts: [{ id: 'fastmail' }, { id: 'other', serverPassword: 'something else', def: { address: 'o@example.org', user: 'o@example.org',
      mail: { ...providerDef().mail!, imapHost: 'imap.other.example', smtpHost: 'smtp.other.example' } } }] });
    const r = await search(w, ['fastmail', 'other']) as { items: unknown[]; sources: Record<string, unknown>[] };
    expect(r.items).toHaveLength(2);
    expect(r.sources.map((s) => [s.account, s.status, s.code, s.hint])).toEqual([['fastmail', 'ok', undefined, undefined], ['other', 'error', 'upstream_auth_failed', PROVIDER_HINT]]);
  });

  it('iCloud: with a panel password the hint names the page; with the Worker secret its errors are exactly what they were', async () => {
    const seed = providerSeed();
    const panel = await createProviderWorld({ accounts: [], icloudPassword: PANEL_ICLOUD_PASSWORD, icloud: { seed, password: 'another one' } });
    expect(await refusal(search(panel, ['icloud']))).toEqual({ code: 'upstream_auth_failed', hint: ICLOUD_PASSWORD_HINT });
    const gone = await createProviderWorld({ accounts: [], icloudPassword: null, icloud: { seed, password: TEST_PASSWORD } });
    expect(await refusal(search(gone, ['icloud']))).toEqual({ code: 'disabled', reason: 'account_password_missing', hint: PASSWORD_MISSING_HINT });
    expect(gone.connects).toEqual([]);   // the Worker secret would have worked: it is never tried instead
    const worker = await createProviderWorld({ accounts: [{ id: 'fastmail' }], icloud: { seed, password: 'another one' } });
    expect(await refusal(search(worker, ['icloud']))).toEqual({ code: 'upstream_auth_failed' });
  });
});
