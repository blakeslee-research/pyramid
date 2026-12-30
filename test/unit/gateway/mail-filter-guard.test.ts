// The S3 rollback guard (groundwork for the mail filter of a later step; src/gateway/tools.ts mailFilterRefuses, run first in
// handleCall). With ToolDeps.mailFilterPresent true (handler.ts sets it from SettingsView.mailFilterPresent: a stored
// `mailFilter` section this code cannot apply, or settings it cannot read), every mail call that reads or names stored mail
// is refused, before any entry, egress, quota or idempotency call:
//   upstream_unavailable{reason:'mail_filter_unavailable', hint: MAIL_FILTER_HINT}
// mail_list_folders, mail_search, mail_get, mail_get_attachment, mail_update, and mail_draft / mail_send when replyToId or
// forwardId is given (by the model or fixed by a preset). A draft or send naming no stored message still works; calendar
// and contacts tools are unaffected; a preset inherits the guard from its base. With the flag false (or absent) nothing
// changes; the tool list is the same either way. The audit row and the log lines carry no mail detail.
import { createMcpHandler } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { toolSurface } from '../../../src/gateway/surface';
import { MAIL_FILTER_HINT, MAIL_FILTER_UNKNOWN_HINT, mailFilterRefuses } from '../../../src/gateway/tools';
import { buildServer, type ToolDeps } from '../../../src/mcp/server';
import { resetSettingsCache } from '../../../src/settings/store';
import { CATEGORY_TOOL_NAMES, parseToolsItems, toolsViewOf, type PresetDef, type ToolsView } from '../../../src/settings/tools-doc';
import { catalogTool } from '../../../src/gateway/tool-catalog';
import { FAKE_IDS } from '../../fakes/fake-entries';
import { callTool, errorOf, harness, ICLOUD, readRpc, resetSeam, v2Of, type Harness, type ToolResult } from '../mcp/helpers';

afterEach(() => resetSeam());

const MSG = v2Of(FAKE_IDS.message);
const FRIEND = 'friend@example.org';
const MAIL = { subject: 'Quarterly figures', body: 'See the attached notes.' };

const PRESETS: Record<string, PresetDef> = {
  search_icloud: { base: 'mail_search', description: 'Search iCloud.', fixed: { accounts: ['icloud'] }, blocked: [] },
  read_short: { base: 'mail_get', description: 'Read briefly.', fixed: { maxChars: 2000 }, blocked: [] },
  reply_fixed: { base: 'mail_draft', description: 'Reply to one email.', fixed: { replyToId: MSG }, blocked: [] },
  send_to_friend: { base: 'mail_send', description: 'Send to a friend.', fixed: { to: [FRIEND] }, blocked: [] },
};

function viewOf(): ToolsView {
  const parsed = parseToolsItems({ builtin: {}, presets: PRESETS });
  if (parsed === null) throw new Error('fixture: the tools items do not parse');
  return toolsViewOf(parsed);
}

const tdOf = (h: Harness, flag: boolean | undefined, calledName?: string): ToolDeps => ({
  deps: h.deps, scope: h.scope, nonce: 'abcdEFGH', surface: toolSurface(viewOf()),
  ...(calledName !== undefined ? { calledName } : {}), ...(flag !== undefined ? { mailFilterPresent: flag } : {}),
});

async function rpc(td: ToolDeps, method: string, params: Record<string, unknown>): Promise<Record<string, unknown>> {
  const handler = createMcpHandler(() => buildServer(td), { legacy: 'stateless', responseMode: 'auto' });
  const res = await handler.fetch(new Request('https://bridge.test/mcp', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  }));
  return readRpc(null, res);
}

async function call(h: Harness, flag: boolean | undefined, name: string, args: unknown): Promise<ToolResult> {
  const m = await rpc(tdOf(h, flag, name), 'tools/call', { name, arguments: args });
  if (m.error !== undefined) throw new Error(`JSON-RPC error: ${JSON.stringify(m.error)}`);
  return m.result as ToolResult;
}

/** [name, arguments, refused when the flag is true, is a write]. */
const CASES: readonly (readonly [string, Record<string, unknown>, boolean, boolean])[] = [
  ['mail_list_folders', {}, true, false],
  ['mail_search', { text: 'invoice' }, true, false],
  ['mail_get', { id: MSG }, true, false],
  ['mail_get_attachment', { id: MSG, index: 0 }, true, false],
  ['mail_update', { ...ICLOUD, ids: [MSG], markRead: true }, true, true],
  ['mail_draft', { ...ICLOUD, ...MAIL, to: [FRIEND], replyToId: MSG }, true, true],
  ['mail_draft', { ...ICLOUD, ...MAIL, to: [FRIEND], forwardId: MSG }, true, true],
  ['mail_send', { ...ICLOUD, ...MAIL, replyToId: MSG }, true, true],
  ['mail_send', { ...ICLOUD, ...MAIL, to: [FRIEND], forwardId: MSG }, true, true],
  ['mail_draft', { ...ICLOUD, ...MAIL, to: [FRIEND] }, false, true],
  ['mail_send', { ...ICLOUD, ...MAIL, to: [FRIEND] }, false, true],
  // Presets inherit the guard from their base; a preset's fixed reference counts as given.
  ['search_icloud', {}, true, false],
  ['read_short', { id: MSG }, true, false],
  ['reply_fixed', { ...ICLOUD, ...MAIL, to: [FRIEND] }, true, true],
  ['send_to_friend', { ...ICLOUD, ...MAIL }, false, true],
  ['send_to_friend', { ...ICLOUD, ...MAIL, replyToId: MSG }, true, true],
  // Calendar and contacts are unaffected.
  ['calendar_list_calendars', {}, false, false],
  ['contacts_search', {}, false, false],
];

/** Every string of the mail the calls name: none may appear in a log line or an audit row of a refusal. */
const MAIL_DETAIL = [MSG, FAKE_IDS.message, FRIEND, MAIL.subject, MAIL.body, 'invoice'];

describe('the rollback guard: flag true', () => {
  for (const [name, args, refused, write] of CASES) {
    it(`${name} ${JSON.stringify(Object.keys(args))}: ${refused ? 'refused before any work' : 'runs as before'}`, async () => {
      const h = harness();
      // What building the server alone costs (a tools/list): the call may add nothing to it but a write's audit row.
      const b0 = h.state.calls.length;
      await rpc(tdOf(h, true), 'tools/list', {});
      const building = h.state.calls.slice(b0).map((c) => c.method);
      const s0 = h.state.calls.length;
      const e0 = h.egressCalls.length;
      const l0 = h.logs.length;
      const r = await call(h, true, name, args);
      if (!refused) {
        expect(r.isError, JSON.stringify(r)).not.toBe(true);
        expect(h.fake.calls.length).toBeGreaterThan(0);
        return;
      }
      expect(errorOf(r)).toMatchObject({ code: 'upstream_unavailable', reason: 'mail_filter_unavailable', hint: MAIL_FILTER_HINT });
      // Before any entry, egress, quota or idempotency call: a read makes no storage call at all; a write only its audit row.
      expect(h.fake.calls).toEqual([]);
      expect(h.egressCalls.length).toBe(e0);
      expect(h.state.calls.slice(s0).map((c) => c.method)).toEqual([...building, ...(write ? ['recordAudit'] : [])]);
      expect(building.filter((m) => /quota|idem|cursor/i.test(m))).toEqual([]);
      if (write) {
        const base = PRESETS[name]?.base ?? name;
        const row = h.state.audit[h.state.audit.length - 1]!;
        expect([row.tool, row.outcome, row.targets, row.decision]).toEqual([base === name ? name : `${base}/${name}`, 'upstream_unavailable', [], null]);
        for (const d of MAIL_DETAIL) expect(JSON.stringify(row), d).not.toContain(d);
      }
      const lines = h.logs.slice(l0);
      const toolCall = h.records().filter((x) => x.event === 'tool_call').pop()!;
      expect(toolCall.code).toBe('upstream_unavailable');
      for (const d of MAIL_DETAIL) expect(lines.join('\n'), d).not.toContain(d);
    });
  }
});

describe('the rollback guard: flag false or absent changes nothing', () => {
  for (const [name, args] of CASES) {
    it(`${name} ${JSON.stringify(Object.keys(args))}: flag false answers exactly what no flag answers, with the same storage calls`, async () => {
      const run = async (flag: boolean | undefined): Promise<{ msg: string; storage: string[]; audit: string; entries: string }> => {
        const h = harness();
        const r = await call(h, flag, name, args);
        resetSeam();
        return {
          msg: JSON.stringify(r),
          // The storage calls in order (methods: some carry the time), and the audit rows without their time.
          storage: h.state.calls.map((c) => c.method),
          audit: JSON.stringify(h.state.audit.map((x) => ({ ...x, at: 0 }))),
          entries: JSON.stringify(h.fake.calls),
        };
      };
      const none = await run(undefined);
      expect(await run(false)).toEqual(none);
      expect(none.msg).not.toContain('mail_filter_unavailable');
    });
  }

  it('the tool list is the same with the flag true, false and absent', async () => {
    const h = harness();
    const listOf = async (flag: boolean | undefined): Promise<string> => JSON.stringify((await rpc(tdOf(h, flag), 'tools/list', {})).result);
    const none = await listOf(undefined);
    expect(await listOf(false)).toBe(none);
    expect(await listOf(true)).toBe(none);
    // And with no tools section at all (the identity surface).
    const id = (flag: boolean | undefined): ToolDeps => ({ deps: h.deps, scope: h.scope, nonce: 'abcdEFGH', ...(flag !== undefined ? { mailFilterPresent: flag } : {}) });
    expect(JSON.stringify((await rpc(id(true), 'tools/list', {})).result)).toBe(JSON.stringify((await rpc(id(undefined), 'tools/list', {})).result));
  });
});

describe('the rollback guard through the handler: its hint says why it is on (seam 4)', () => {
  /** Stores `sections` as the settings document of the harness's fresh FakeState (and forgets the store's cached head). */
  async function store(h: Harness, sections: Record<string, unknown>): Promise<void> {
    const head = await h.state.settingsGet(-1);
    await h.state.settingsApply(head.rev, JSON.stringify({ v: 1, sections }), 'seed', null);
    resetSettingsCache();
  }
  const MAIL_FILTER = { mailFilter: { minReader: 2, items: { rules: ['a later step'] } } };

  it('a stored mailFilter section, store readable: refused with the filter hint', async () => {
    const h = harness();
    await store(h, MAIL_FILTER);
    const r = await callTool(h, 'mail_search', { text: 'invoice' });
    expect(errorOf(r)).toMatchObject({ code: 'upstream_unavailable', reason: 'mail_filter_unavailable', hint: MAIL_FILTER_HINT });
    expect(h.fake.calls).toEqual([]);
  });

  it('the store unavailable (a young head that held a mailFilter): still refused, with the settings-unreadable hint', async () => {
    const h = harness();
    await store(h, MAIL_FILTER);
    await callTool(h, 'calendar_list_calendars', {});   // caches the head
    h.state.failNext('settingsGet');
    const f0 = h.fake.calls.length;
    const r = await callTool(h, 'mail_search', { text: 'invoice' });
    expect(errorOf(r)).toMatchObject({ code: 'upstream_unavailable', reason: 'mail_filter_unavailable', hint: MAIL_FILTER_UNKNOWN_HINT });
    expect(MAIL_FILTER_UNKNOWN_HINT).not.toBe(MAIL_FILTER_HINT);
    expect(h.fake.calls.length).toBe(f0);
  });

  it('the store readable with no mailFilter section (stored settings of another section, or none): the guard stays off', async () => {
    for (const sections of [null, { icloud: { minReader: 1, items: { enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false } } }]) {
      const h = harness();
      if (sections !== null) await store(h, sections);
      const r = await callTool(h, 'mail_search', { text: 'invoice' });
      expect(r.isError, JSON.stringify(r)).not.toBe(true);
      expect(JSON.stringify(r)).not.toContain('mail_filter_unavailable');
      resetSeam();
    }
  });

  it('the store unavailable with a young head that held no mailFilter: the guard stays off', async () => {
    const h = harness();
    await store(h, { icloud: { minReader: 1, items: { enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false } } });
    await callTool(h, 'calendar_list_calendars', {});
    h.state.failNext('settingsGet');
    const r = await callTool(h, 'mail_search', { text: 'invoice' });
    expect(JSON.stringify(r)).not.toContain('mail_filter_unavailable');
  });
});

describe('mailFilterRefuses (pure)', () => {
  it('every mail category tool but a compose without a reference; no calendar or contacts tool', () => {
    for (const n of CATEGORY_TOOL_NAMES) {
      const spec = catalogTool(n)!.spec!;
      const want = spec.category === 'mail' && n !== 'mail_draft' && n !== 'mail_send';
      expect(mailFilterRefuses(spec, {}, null), n).toBe(want);
    }
    const draft = catalogTool('mail_draft')!.spec!;
    expect(mailFilterRefuses(draft, { replyToId: MSG }, null)).toBe(true);
    expect(mailFilterRefuses(draft, { forwardId: MSG }, null)).toBe(true);
    expect(mailFilterRefuses(draft, { to: [FRIEND] }, null)).toBe(false);
    expect(mailFilterRefuses(draft, 'not an object', null)).toBe(false);
    const s = toolSurface(viewOf());
    expect(mailFilterRefuses(draft, {}, s.byName('reply_fixed')!)).toBe(true);
    expect(mailFilterRefuses(catalogTool('mail_send')!.spec!, {}, s.byName('send_to_friend')!)).toBe(false);
  });
});
