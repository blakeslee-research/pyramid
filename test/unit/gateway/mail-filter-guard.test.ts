// A stored mail filter that CANNOT BE APPLIED (src/gateway/tools.ts mailFilterRefuses, run first in handleCall): the section
// cannot be read by this code, or the settings could not be read (AppDeps.mailFilter.view is {state:'unreadable'}). Every mail
// call that reads or names stored mail is refused, before any entry, egress, quota or idempotency call:
//   upstream_unavailable{reason:'mail_filter_unavailable', hint}
// mail_list_folders, mail_search, mail_get, mail_get_attachment, mail_update, and mail_draft / mail_send when replyToId or
// forwardId is given (by the model or fixed by a preset). A draft or send naming no stored message still works; calendar
// and contacts tools are unaffected; a preset inherits the refusal from its base. The audit row and the log lines carry no
// mail detail.
// A filter that CAN be applied refuses nothing here (it is applied below, src/gateway/mail-filter/enforce.ts; a preset inherits
// that too, shown here over the real iCloud entry), and with no filter stored nothing changes at all. The tool list is the
// same in every case.
import { createMcpHandler } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import type { MailConnector, MailContainerDto } from '../../../src/categories/mail/dto';
import { icloudMail } from '../../../src/connectors/icloud-mail/manifest';
import type { AppDeps } from '../../../src/core/context';
import type { Env } from '../../../src/core/env';
import { BridgeError } from '../../../src/core/errors';
import { __setMailConnectorsForTest } from '../../../src/gateway/call-context';
import type { AnyConnectorManifest, LocalId } from '../../../src/gateway/contract';
import { defineConnector } from '../../../src/gateway/kit';
import { createMailFilterRuntime } from '../../../src/gateway/mail-filter/enforce';
import { toolSurface } from '../../../src/gateway/surface';
import { MAIL_FILTER_HINT, MAIL_FILTER_UNKNOWN_HINT, mailFilterRefuses } from '../../../src/gateway/tools';
import { buildServer, type ToolDeps } from '../../../src/mcp/server';
import { packMailboxLocal } from '../../../src/protocols/imap/local-id';
import {
  mailFilterViewOf, newFilterPolicy, newMailFilterItems, UNREADABLE_SECTION, UNREADABLE_SETTINGS, type FilterPolicy, type MailFilterView,
} from '../../../src/settings/mail-filter-doc';
import { resetSettingsCache } from '../../../src/settings/store';
import { CATEGORY_TOOL_NAMES, parseToolsItems, toolsViewOf, type PresetDef, type ToolsView } from '../../../src/settings/tools-doc';
import { catalogTool } from '../../../src/gateway/tool-catalog';
import { FakeAi } from '../../fakes/fake-ai';
import { FAKE_IDS } from '../../fakes/fake-entries';
import type { TestDeps } from '../../fakes/test-deps';
import { harness as mailHarness, imapLogin, logout } from '../mail/helpers';
import { callTool, enveloped, errorOf, harness, ICLOUD, readRpc, resetSeam, v2Of, type Harness, type ToolResult } from '../mcp/helpers';

afterEach(() => {
  resetSeam();
  __setMailConnectorsForTest(null);
});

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

const HIDE_BANK: FilterPolicy = { ...newFilterPolicy(), rules: [{ kind: 'domain', value: 'bank.example', effect: 'block', field: 'from' }] };
const READY: MailFilterView = mailFilterViewOf({ ...newMailFilterItems(), defaults: HIDE_BANK });

/** The request's deps as the handler makes them for a stored filter with this view; undefined: the deps as they are. */
function withFilter(t: TestDeps, view: MailFilterView | null | undefined): AppDeps {
  if (view === undefined) return t.deps;
  return { ...t.deps, mailFilter: createMailFilterRuntime(view, { env: { AI: FakeAi.forbidden() } as unknown as Env, state: t.state, now: t.deps.now }) };
}
const tdOf = (t: TestDeps, view: MailFilterView | null | undefined, calledName?: string): ToolDeps => ({
  deps: withFilter(t, view), scope: t.scope, nonce: 'abcdEFGH', surface: toolSurface(viewOf()), ...(calledName !== undefined ? { calledName } : {}),
});

async function rpc(td: ToolDeps, method: string, params: Record<string, unknown>): Promise<Record<string, unknown>> {
  const handler = createMcpHandler(() => buildServer(td), { legacy: 'stateless', responseMode: 'auto' });
  const res = await handler.fetch(new Request('https://bridge.test/mcp', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  }));
  return readRpc(null, res);
}

async function call(t: TestDeps, view: MailFilterView | null | undefined, name: string, args: unknown): Promise<ToolResult> {
  const m = await rpc(tdOf(t, view, name), 'tools/call', { name, arguments: args });
  if (m.error !== undefined) throw new Error(`JSON-RPC error: ${JSON.stringify(m.error)}`);
  return m.result as ToolResult;
}

/** [name, arguments, refused under a filter that cannot be applied, is a write]. */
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
  // Presets inherit the refusal from their base; a preset's fixed reference counts as given.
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

for (const [view, hint] of [[UNREADABLE_SECTION, MAIL_FILTER_HINT], [UNREADABLE_SETTINGS, MAIL_FILTER_UNKNOWN_HINT]] as const) {
  describe(`a filter that cannot be applied (${view.cause})`, () => {
    for (const [name, args, refused, write] of CASES) {
      it(`${name} ${JSON.stringify(Object.keys(args))}: ${refused ? 'refused before any work' : 'runs as before'}`, async () => {
        const h = harness();
        // What building the server alone costs (a tools/list): the call may add nothing to it but a write's audit row.
        const b0 = h.state.calls.length;
        await rpc(tdOf(h, view), 'tools/list', {});
        const building = h.state.calls.slice(b0).map((c) => c.method);
        const s0 = h.state.calls.length;
        const e0 = h.egressCalls.length;
        const l0 = h.logs.length;
        const r = await call(h, view, name, args);
        if (!refused) {
          expect(r.isError, JSON.stringify(r)).not.toBe(true);
          expect(h.fake.calls.length).toBeGreaterThan(0);
          return;
        }
        expect(errorOf(r)).toMatchObject({ code: 'upstream_unavailable', reason: 'mail_filter_unavailable', hint });
        // Before any entry, egress, quota or idempotency call: a read makes no storage call at all; a write only its audit row.
        expect(h.fake.calls).toEqual([]);
        expect(h.egressCalls.length).toBe(e0);
        expect(h.state.calls.slice(s0).map((c) => c.method)).toEqual([...building, ...(write ? ['recordAudit'] : [])]);
        expect(building.filter((m) => /quota|idem|cursor/i.test(m))).toEqual([]);
        const base = PRESETS[name]?.base ?? name;
        if (write) {
          const row = h.state.audit[h.state.audit.length - 1]!;
          expect([row.tool, row.outcome, row.targets, row.decision]).toEqual([base === name ? name : `${base}/${name}`, 'upstream_unavailable', [], null]);
          for (const d of MAIL_DETAIL) expect(JSON.stringify(row), d).not.toContain(d);
        }
        const lines = h.logs.slice(l0);
        const records = h.records();
        expect(records.filter((x) => x.event === 'mail_filter')).toEqual([{ level: 'info', event: 'mail_filter', cid: h.scope.correlationId, tool: base, reason: 'section_unreadable' }]);
        expect(records.filter((x) => x.event === 'tool_call').pop()!.code).toBe('upstream_unavailable');
        for (const d of MAIL_DETAIL) expect(lines.join('\n'), d).not.toContain(d);
      });
    }
  });
}

describe('no filter stored, or one that can be applied: nothing is refused here', () => {
  for (const [name, args] of CASES) {
    it(`${name} ${JSON.stringify(Object.keys(args))}: the same answer, storage calls, audit rows, entry calls and lines`, async () => {
      const run = async (view: MailFilterView | null | undefined): Promise<Record<string, unknown>> => {
        const h = harness();
        const r = await call(h, view, name, args);
        resetSeam();
        return {
          msg: JSON.stringify(r),
          // The storage calls in order (methods: some carry the time), and the audit rows without their time.
          storage: h.state.calls.map((c) => c.method),
          audit: JSON.stringify(h.state.audit.map((x) => ({ ...x, at: 0 }))),
          entries: JSON.stringify(h.fake.calls),
          lines: h.records().map((x) => x.event),
        };
      };
      const none = await run(undefined);
      expect(await run(null)).toEqual(none);
      expect(await run(READY)).toEqual(none);
      expect(none.msg).not.toContain('mail_filter_unavailable');
    });
  }

  it('the tool list is the same with no filter, a readable one and one that cannot be applied', async () => {
    const h = harness();
    const listOf = async (td: ToolDeps): Promise<string> => JSON.stringify((await rpc(td, 'tools/list', {})).result);
    const views = [null, READY, UNREADABLE_SECTION, UNREADABLE_SETTINGS];
    const none = await listOf(tdOf(h, undefined));
    for (const view of views) expect(await listOf(tdOf(h, view))).toBe(none);
    // And with no tools section at all (the identity surface).
    const id = (view: MailFilterView | null | undefined): ToolDeps => ({ deps: withFilter(h, view), scope: h.scope, nonce: 'abcdEFGH' });
    for (const view of views) expect(await listOf(id(view))).toBe(await listOf(id(undefined)));
  });
});

describe('through the handler: the stored section decides', () => {
  /** Stores `sections` as the settings document of the harness's fresh FakeState (and forgets the store's cached head). */
  async function store(h: Harness, sections: Record<string, unknown>): Promise<void> {
    const head = await h.state.settingsGet(-1);
    await h.state.settingsApply(head.rev, JSON.stringify({ v: 1, sections }), 'seed', null);
    resetSettingsCache();
  }
  const READABLE = { mailFilter: { minReader: 1, items: { ...newMailFilterItems(), defaults: HIDE_BANK } } };
  const UNREADABLE = { mailFilter: { minReader: 2, items: { rules: ['a later step'] } } };
  const ICLOUD_ON = { icloud: { minReader: 1, items: { enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false } } };

  it('a readable section is applied, not refused', async () => {
    const h = harness();
    await store(h, READABLE);
    const r = await callTool(h, 'mail_search', { text: 'invoice' });
    expect(r.isError, JSON.stringify(r)).not.toBe(true);
    expect(h.fake.callsTo('mail', 'search')).toHaveLength(1);
  });

  it('a section this code cannot read (a later version, a value of another shape): refused with the filter hint; a new draft still works', async () => {
    for (const sections of [UNREADABLE, { mailFilter: { minReader: 1, items: { ...newMailFilterItems(), mode: 'block' } } }, { mailFilter: 'no section' }]) {
      const h = harness();
      await store(h, sections);
      expect(errorOf(await callTool(h, 'mail_search', { text: 'invoice' }))).toMatchObject({ code: 'upstream_unavailable', reason: 'mail_filter_unavailable', hint: MAIL_FILTER_HINT });
      expect(h.fake.calls).toEqual([]);
      expect((await callTool(h, 'mail_draft', { ...ICLOUD, ...MAIL, to: [FRIEND] })).isError).not.toBe(true);
      resetSeam();
    }
  });

  it('the store unavailable after a young head that held a filter, readable or not: refused, with the settings hint', async () => {
    for (const sections of [READABLE, UNREADABLE]) {
      const h = harness();
      await store(h, sections);
      await callTool(h, 'calendar_list_calendars', {});   // caches the head
      h.state.failNext('settingsGet');
      const f0 = h.fake.calls.length;
      const r = await callTool(h, 'mail_search', { text: 'invoice' });
      expect(errorOf(r)).toMatchObject({ code: 'upstream_unavailable', reason: 'mail_filter_unavailable', hint: MAIL_FILTER_UNKNOWN_HINT });
      expect(h.fake.calls.length).toBe(f0);
      resetSeam();
    }
    expect(MAIL_FILTER_UNKNOWN_HINT).not.toBe(MAIL_FILTER_HINT);
  });

  it('PANEL_SETTINGS=off keeps the filter: an unreadable one refuses mail, a failed read refuses mail only, none refuses nothing', async () => {
    const off = (): Harness => {
      resetSettingsCache();
      return harness({ env: { PANEL_SETTINGS: 'off' } });
    };
    const search = async (h: Harness): Promise<ToolResult> => callTool(h, 'mail_search', { text: 'invoice' });
    const unreadable = off();
    await store(unreadable, UNREADABLE);
    expect(errorOf(await search(unreadable))).toMatchObject({ reason: 'mail_filter_unavailable', hint: MAIL_FILTER_HINT });
    expect(unreadable.fake.calls).toEqual([]);
    resetSeam();

    // The store does not answer and nothing is cached: mail is refused, every other tool works as it does under the switch.
    const failed = off();
    failed.state.failNext('settingsGet');
    expect(errorOf(await search(failed))).toMatchObject({ reason: 'mail_filter_unavailable', hint: MAIL_FILTER_UNKNOWN_HINT });
    expect(failed.fake.calls).toEqual([]);
    for (const name of ['calendar_list_calendars', 'contacts_search']) {
      resetSettingsCache();
      failed.state.failNext('settingsGet');
      expect((await callTool(failed, name, {})).isError, name).not.toBe(true);
    }
    resetSeam();

    // Readable: applied below this layer, not refused. No filter stored: nothing is refused.
    for (const sections of [READABLE, ICLOUD_ON]) {
      const h = off();
      await store(h, sections);
      expect((await search(h)).isError).not.toBe(true);
      expect(h.fake.callsTo('mail', 'search')).toHaveLength(1);
      resetSeam();
    }
  });

  it('no mailFilter section (settings of another section, or none), the store available or not after a young head: nothing is refused', async () => {
    for (const sections of [null, ICLOUD_ON]) {
      const h = harness();
      if (sections !== null) await store(h, sections);
      for (const fail of [false, true]) {
        if (fail) h.state.failNext('settingsGet');
        expect(JSON.stringify(await callTool(h, 'mail_search', { text: 'invoice' }))).not.toContain('mail_filter_unavailable');
      }
      resetSeam();
    }
  });
});

describe('a preset inherits a filter that is applied', () => {
  const inbox: MailContainerDto = {
    local: packMailboxLocal('INBOX') as LocalId, name: 'INBOX', fullName: 'INBOX', path: ['INBOX'], kind: 'folder', role: 'inbox', roleHints: [], selectable: true, messages: null, unseen: null,
  };
  /** The iCloud account with one message, whose sender `from` decides whether the filter hides it. */
  function install(from: string, opened: string[]): void {
    const local = FAKE_IDS.message.slice('m1.'.length) as LocalId;
    const bytes = new TextEncoder().encode(`From: ${from}\r\nSubject: s\r\n\r\nbody`);
    const envelope = {
      local, containers: [inbox.local], containerName: 'INBOX', receivedAt: null, flags: { seen: false, flagged: false, answered: false, draft: false },
      sizeBytes: bytes.length, hasAttachments: null, snippet: null, headerBlock: bytes,
    };
    const conn: MailConnector = {
      listContainers: async () => [inbox, { ...inbox, local: packMailboxLocal('Drafts') as LocalId, name: 'Drafts', fullName: 'Drafts', path: ['Drafts'], role: 'drafts' }],
      resolveContainer: async (ref) => ('role' in ref && ref.role === 'drafts' ? { ...inbox, role: 'drafts' } : inbox),
      search: async () => ({ items: [envelope], next: null }),
      describe: async (ids) => ({ items: ids.map((x) => (x === local ? { local: x, found: true as const, envelope } : { local: x, found: false as const, error: 'not_found' as const })) }),
      fetchMessage: async (x) => {
        opened.push(x);
        return { mode: 'get', bytes, sizeBytes: bytes.length, envelope };
      },
      update: async () => { throw new BridgeError('internal'); },
      saveDraft: async () => ({ local: null }),
      saveSentCopy: async () => ({ local: null }),
    };
    __setMailConnectorsForTest({ 'icloud-mail': defineConnector(icloudMail, { capabilities: async () => icloudMail.baseCapabilities.slice(), create: () => conn }) as unknown as AnyConnectorManifest });
  }
  const callIt = async (name: string, args: unknown): Promise<ToolResult> => call(await mailHarness([[...imapLogin(), ...logout('a2')]]), READY, name, args);

  it('search, get and a fixed reply find nothing of a hidden message, exactly as their base tools do', async () => {
    const opened: string[] = [];
    install('alerts@bank.example', opened);
    expect(enveloped(await callIt('search_icloud', {})).result.items).toEqual([]);
    const pairs: readonly (readonly [string, Record<string, unknown>, string, Record<string, unknown>])[] = [
      ['read_short', { id: MSG }, 'mail_get', { id: MSG }],
      ['reply_fixed', { ...ICLOUD, ...MAIL, to: [FRIEND] }, 'mail_draft', { ...ICLOUD, ...MAIL, to: [FRIEND], replyToId: MSG }],
    ];
    for (const [preset, args, base, baseArgs] of pairs) {
      const { correlationId: _p, ...got } = errorOf(await callIt(preset, args));
      const { correlationId: _b, ...want } = errorOf(await callIt(base, baseArgs));
      expect(got.code).toBe('not_found');
      expect(got).toEqual(want);
    }
    expect(opened).toEqual([]);
  });

  it('and a visible message is found and opened through them', async () => {
    const opened: string[] = [];
    install('pal@friends.example', opened);
    expect(enveloped(await callIt('search_icloud', {})).result.items).toHaveLength(1);
    expect((await callIt('read_short', { id: MSG })).isError).not.toBe(true);
    expect(opened).toHaveLength(1);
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
