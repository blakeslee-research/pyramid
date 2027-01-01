// src/gateway/mail-filter/enforce.ts: the filtered connector, method by method, over an in-memory mailbox that behaves as
// the IMAP connector does (the parts the filter relies on). The rules, the facts, the classifier, the verdict cache and
// the budget are the real modules; the model is test/fakes/fake-ai.ts and the store test/fakes/fake-state.ts.
//
// What it proves: a caught message or folder answers exactly what a missing one answers, through the same calls; pages are
// refilled within the bounds; an update never touches a caught id; whatever cannot be judged is hidden and said to be
// unchecked; and with no filter the connector is the checked one itself, with nothing added.
import { afterEach, describe, expect, it } from 'vitest';
import type { MailConnector, MailContainerDto, MailContainerRef, MailEnvelopeDto, MailRole } from '../../../../src/categories/mail/dto';
import type { ServiceContext } from '../../../../src/core/context';
import type { Env } from '../../../../src/core/env';
import { BridgeError } from '../../../../src/core/errors';
import type { Checked, LocalId } from '../../../../src/gateway/contract';
import { __closeCircuitForTest } from '../../../../src/gateway/mail-filter/classifier';
import {
  createMailFilterRuntime, endMailFilter, filterUnwired, MAIL_FILTER_HINT, MAIL_FILTER_UNCHECKED_HINT, MAIL_FILTER_UNKNOWN_HINT, mailConnectorFor,
  MAX_RAW_PAGES, REFILL_PAGE_MIN,
} from '../../../../src/gateway/mail-filter/enforce';
import type { FilterPolicy, FilterRule, MailFilterConnectorId, MailFilterView } from '../../../../src/gateway/mail-filter/types';
import { packMailboxLocal, packMessageLocal, unpackMailboxLocal, unpackMessageLocal } from '../../../../src/protocols/imap/local-id';
import {
  mailFilterViewOf, newFilterPolicy, newMailFilterItems, UNREADABLE_SECTION, UNREADABLE_SETTINGS, type FilterAi,
} from '../../../../src/settings/mail-filter-doc';
import { AI_FAILURES, FakeAi, MALFORMED_ANSWERS, type AiFailure, type MalformedAnswer } from '../../../fakes/fake-ai';
import { FakeState } from '../../../fakes/fake-state';
import { captureLogger, testServiceContext } from '../../../fakes/test-deps';

afterEach(() => __closeCircuitForTest());

// =====================================================================================================================
// The mailbox

const UV = 7;
const BANK = 'alerts@bank.example';
const PAL = 'pal@friends.example';

interface Msg { readonly folder: string; readonly uid: number; readonly from: string; readonly subject: string; readonly noHeader?: true; readonly to?: string }
const FOLDERS: readonly (readonly [string, MailRole | null])[] = [
  ['INBOX', 'inbox'], ['Drafts', 'drafts'], ['Sent Messages', 'sent'], ['Deleted Messages', 'trash'], ['Archive', 'archive'], ['Finance', null], ['Finance/Bank', null], ['Work', null],
];
const box = (name: string): LocalId => packMailboxLocal(name) as LocalId;
const id = (folder: string, uid: number, uv = UV): LocalId => packMessageLocal(folder, uv, uid) as LocalId;
const enc = new TextEncoder();

function containerOf(name: string, role: MailRole | null, counts: boolean): MailContainerDto {
  const path = name.split('/');
  return {
    local: box(name), name: path[path.length - 1]!, fullName: name, path, kind: 'folder', role, roleHints: [], selectable: true,
    messages: counts ? 12 : null, unseen: counts ? 3 : null,
  };
}
function envelopeOf(m: Msg, snippets: boolean): MailEnvelopeDto {
  return {
    local: id(m.folder, m.uid), containers: [box(m.folder)], containerName: m.folder, receivedAt: '2026-12-30T08:00:00.000Z',
    flags: { seen: false, flagged: false, answered: false, draft: false }, sizeBytes: 100, hasAttachments: null,
    snippet: snippets ? { kind: 'mime', bytes: enc.encode(`Content-Type: text/plain\r\n\r\nBody of ${m.subject}\r\n`) } : null,
    headerBlock: m.noHeader === true ? null : enc.encode(`From: Someone <${m.from}>\r\nTo: ${m.to ?? 'owner@icloud.example'}\r\nSubject: ${m.subject}\r\n\r\n`),
  };
}

interface World { readonly conn: Checked<MailConnector>; readonly calls: { readonly method: string; readonly args: readonly unknown[] }[]; searchError?: { after: number; error: Error } }

/** The mailbox behind a connector; every call is recorded. `without`: optional methods the connector lacks. */
function world(messages: readonly Msg[], without: readonly (keyof MailConnector)[] = [], folders = FOLDERS): World {
  const calls: World['calls'] = [];
  const w = { calls } as { calls: World['calls']; conn: Checked<MailConnector>; searchError?: World['searchError'] };
  let searches = 0;
  const roleOf = (role: string): MailContainerDto => {
    const hit = folders.find(([, r]) => r === role);
    if (hit === undefined) throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
    return containerOf(hit[0], hit[1], false);
  };
  const methods: MailConnector = {
    listContainers: async (o) => folders.map(([n, r]) => containerOf(n, r, o?.counts === true)),
    resolveContainer: async (ref: MailContainerRef) => {
      if ('role' in ref) return roleOf(ref.role);
      if ('ref' in ref) {
        if (folders.some(([, r]) => r === ref.ref.toLowerCase())) return roleOf(ref.ref.toLowerCase());
        const hit = folders.find(([n]) => n === ref.ref);
        if (hit === undefined) throw new BridgeError('not_found', { field: ref.field });
        return containerOf(hit[0], hit[1], false);
      }
      const name = unpackMailboxLocal(ref.local)!;
      const hit = folders.find(([n]) => n === name);
      return hit !== undefined ? containerOf(hit[0], hit[1], false) : { ...containerOf(name, null, false), name, path: [name] };
    },
    search: async (q, page) => {
      searches += 1;
      if (w.searchError !== undefined && searches > w.searchError.after) throw w.searchError.error;
      const below = page.position !== null && 'u' in page.position ? page.position.u : Infinity;
      const found = messages.filter((m) => box(m.folder) === q.container && m.uid < below).sort((a, b) => b.uid - a.uid);
      const items = found.slice(0, page.limit);
      const last = items[items.length - 1];
      return {
        items: items.map((m) => envelopeOf(m, q.includeSnippets)),
        next: found.length > items.length && last !== undefined ? { f: last.folder, uv: UV, u: last.uid } : null,
      };
    },
    fetchMessage: async (local, o) => {
      const r = unpackMessageLocal(local)!;
      const m = messages.find((x) => x.folder === r.mailbox && x.uid === r.uid)!;
      const bytes = enc.encode(`Subject: ${m.subject}\r\n\r\nbody`);
      if (o.mode === 'get') return { mode: 'get', bytes, sizeBytes: bytes.length, envelope: envelopeOf(m, false) };
      return { mode: o.mode, bytes, sizeBytes: bytes.length };
    },
    describe: async (ids, o) => ({
      items: ids.map((local) => {
        const r = unpackMessageLocal(local)!;
        if (!folders.some(([n]) => n === r.mailbox)) return { local, found: false as const, error: 'not_found' as const, reason: 'mailbox' as const };
        if (r.uidValidity !== UV) return { local, found: false as const, error: 'stale_id' as const };
        const m = messages.find((x) => x.folder === r.mailbox && x.uid === r.uid);
        return m === undefined ? { local, found: false as const, error: 'not_found' as const } : { local, found: true as const, envelope: envelopeOf(m, o.snippets) };
      }),
    }),
    update: async (ids) => ({ results: ids.map((local) => ({ local, ok: true, newLocal: null, error: null })), firstFatal: null }),
    saveDraft: async () => ({ local: id('Drafts', 99) }),
    saveSentCopy: async () => ({ local: id('Sent Messages', 99) }),
    threadRef: async () => '18c2f0a1b2c3d4ff',
  };
  const conn: Record<string, unknown> = {};
  for (const [name, f] of Object.entries(methods)) {
    if (without.includes(name as keyof MailConnector)) continue;
    conn[name] = async (...args: unknown[]) => {
      calls.push({ method: name, args: structuredClone(args) });
      return (f as (...a: unknown[]) => Promise<unknown>)(...args);
    };
  }
  w.conn = Object.freeze(conn) as unknown as Checked<MailConnector>;
  return w;
}
const methodsOf = (w: World): string[] => w.calls.map((c) => c.method);

// =====================================================================================================================
// A filtered call

const block = (kind: 'address' | 'domain', value: string): FilterRule => ({ kind, value, effect: 'block', field: 'from' });
const folderRule = (value: string, effect: 'block' | 'allow' = 'block'): FilterRule => ({ kind: 'folder', value, effect });
const policyOf = (over: Partial<FilterPolicy>): FilterPolicy => ({ ...newFilterPolicy(), ...over });
const BLOCK_BANK = policyOf({ rules: [block('address', BANK)] });
/** AI on with one category; the subjects below match none of its words, so the model decides them. */
const ASK = policyOf({ categories: ['financial'], ai: true });
const scored = (): FakeAi => new FakeAi({ score: (q, s) => (q === 'financial' && /zebra/.test(s.subject) ? 0.9 : 0.02) });

function viewOf(policy: FilterPolicy, ai: Partial<FilterAi> = {}): MailFilterView {
  const items = newMailFilterItems();
  items.accounts.icloud = policy;
  items.ai = { ...items.ai, ...ai };
  return mailFilterViewOf(items);
}

interface CallOptions {
  readonly tool?: string; readonly ai?: FakeAi | null; readonly settings?: Partial<FilterAi>; readonly budgetMs?: number; readonly state?: FakeState;
  readonly connector?: MailFilterConnectorId; readonly view?: MailFilterView;
}
interface Call { readonly conn: MailConnector; end(): Promise<Record<string, unknown>>; readonly state: FakeState; readonly sctx: ServiceContext; readonly lines: string[] }

/** The connector one call gets under `policy`; `end()` ends the call and gives its one `mail_filter` line. */
function call(w: World, policy: FilterPolicy, o: CallOptions = {}): Call {
  const state = o.state ?? new FakeState();
  const log = captureLogger();
  const sctx: ServiceContext = { ...testServiceContext(log.log, o.budgetMs ?? 120_000), notes: { undecided: new Map() } };
  const ai = o.ai === undefined ? FakeAi.forbidden() : o.ai;
  const runtime = createMailFilterRuntime(o.view ?? viewOf(policy, o.settings), { env: (ai === null ? {} : { AI: ai }) as unknown as Env, state, now: () => Date.now() });
  const conn = mailConnectorFor(w.conn, runtime, { account: 'icloud', connector: o.connector ?? 'icloud-mail', tool: o.tool ?? 'mail_search', sctx, log: log.log });
  return {
    conn: conn as MailConnector, state, sctx, lines: log.lines,
    end: async () => {
      await endMailFilter(conn);
      const lines = log.records().filter((r) => r.event === 'mail_filter');
      expect(lines).toHaveLength(1);
      return lines[0] as unknown as Record<string, unknown>;
    },
  };
}

interface Failure { readonly code: string; readonly detail: unknown }
async function failure(run: Promise<unknown>): Promise<Failure> {
  try {
    await run;
  } catch (e) {
    if (e instanceof BridgeError) return { code: e.code, detail: { ...e.detail } };
    throw e;
  }
  throw new Error('expected a refusal');
}
const UNCHECKED: Failure = { code: 'upstream_unavailable', detail: { reason: 'mail_filter_unavailable', hint: MAIL_FILTER_UNCHECKED_HINT } };
const query = (folder: string, includeSnippets = false) => ({ container: box(folder), includeSnippets });
const first = (limit: number) => ({ limit, position: null });
const uids = (items: readonly MailEnvelopeDto[]): number[] => items.map((e) => unpackMessageLocal(e.local)!.uid);
const inbox = (n: number, caught: (uid: number) => boolean): Msg[] =>
  Array.from({ length: n }, (_, i) => ({ folder: 'INBOX', uid: i + 1, from: caught(i + 1) ? BANK : PAL, subject: `note ${i + 1}` }));

// =====================================================================================================================

describe('which connector an operation receives', () => {
  const w = world([]);
  const ctx = { account: 'icloud', connector: 'icloud-mail' as const, tool: 'mail_search', sctx: testServiceContext(captureLogger().log), log: captureLogger().log };
  const runtimeOf = (view: MailFilterView | null) => createMailFilterRuntime(view, { env: { AI: FakeAi.forbidden() } as unknown as Env, state: new FakeState(), now: () => 0 });

  it('no stored filter: no runtime at all, and the checked connector ITSELF', () => {
    expect(runtimeOf(null)).toBeNull();
    expect(mailConnectorFor(w.conn, null, ctx)).toBe(w.conn);
    expect(endMailFilter(w.conn)).toBeUndefined();
  });

  it('a stored filter that catches nothing for this account: the checked connector ITSELF', () => {
    for (const p of [policyOf({}), policyOf({ ai: true }), policyOf({ rules: [folderRule('Work', 'allow')] })]) expect(mailConnectorFor(w.conn, runtimeOf(viewOf(p)), ctx)).toBe(w.conn);
  });

  it('a filter that applies: another object with the same rows but `describe`, frozen, nothing inherited', () => {
    const got = mailConnectorFor(w.conn, runtimeOf(viewOf(BLOCK_BANK)), ctx);
    expect(got).not.toBe(w.conn);
    expect(Object.keys(got).sort()).toEqual(Object.keys(w.conn).filter((k) => k !== 'describe').sort());
    expect(Object.getPrototypeOf(got)).toBeNull();
    expect(Object.isFrozen(got)).toBe(true);
    const bare = world([], ['update', 'saveDraft', 'saveSentCopy', 'threadRef']);
    for (const v of [viewOf(BLOCK_BANK), UNREADABLE_SECTION]) {
      expect(Object.keys(mailConnectorFor(bare.conn, runtimeOf(v), ctx)).sort()).toEqual(['fetchMessage', 'listContainers', 'resolveContainer', 'search']);
    }
  });

  it('the runtime member undefined is a plumbing fault outside test mode, and only there', () => {
    expect(filterUnwired(undefined, false)).toBe(true);
    expect(filterUnwired(undefined, true)).toBe(false);
    expect(filterUnwired(null, false)).toBe(false);
    expect(mailConnectorFor(w.conn, undefined, ctx)).toBe(w.conn);
  });
});

describe('folders', () => {
  it('a hidden folder and its subfolders are not listed; no count is shown or asked for', async () => {
    const w = world([]);
    const c = call(w, policyOf({ rules: [folderRule('finance')] }), { tool: 'mail_list_folders' });
    const got = await c.conn.listContainers({ counts: true });
    expect(got.map((x) => x.fullName)).toEqual(['INBOX', 'Drafts', 'Sent Messages', 'Deleted Messages', 'Archive', 'Work']);
    expect(got.every((x) => x.messages === null && x.unseen === null)).toBe(true);
    expect(w.calls).toEqual([{ method: 'listContainers', args: [{ counts: false }] }]);
    expect(await c.end()).toMatchObject({ examined: 0, hidden: 0, rawPages: 0 });
  });

  it('an allow-only-these-folders policy lists and resolves only them', async () => {
    const c = call(world([]), policyOf({ mode: 'allow', rules: [folderRule('Work', 'allow')] }));
    expect((await c.conn.listContainers()).map((x) => x.fullName)).toEqual(['Work']);
    expect((await c.conn.resolveContainer({ ref: 'Work', field: 'folder' })).fullName).toBe('Work');
    expect(await failure(c.conn.resolveContainer({ role: 'inbox' }))).toEqual({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
  });

  it('a hidden folder answers exactly what a missing one answers, in every form of reference', async () => {
    const policy = policyOf({ rules: [folderRule('Finance'), folderRule('archive')] });
    const without = FOLDERS.filter(([n]) => !n.startsWith('Finance') && n !== 'Archive');
    for (const ref of [
      { ref: 'Finance', field: 'folder' }, { ref: 'Finance', field: 'moveTo' }, { role: 'archive' }, { local: box('Finance') }, { local: box('Archive') },
    ] as MailContainerRef[]) {
      const answer = async (w: World): Promise<unknown> => {
        try {
          return await call(w, policy).conn.resolveContainer(ref);
        } catch (e) {
          return failure(Promise.reject(e));
        }
      };
      expect(await answer(world([])), JSON.stringify(ref)).toEqual(await answer(world([], [], without)));
    }
  });

  it('a role word given as the folder name answers the role\'s refusal, as IMAP does', async () => {
    const c = call(world([]), policyOf({ rules: [folderRule('archive')] }));
    expect(await failure(c.conn.resolveContainer({ ref: 'Archive', field: 'folder' }))).toEqual({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
  });

  it('resolving a hidden folder runs the connector\'s own miss once (the refresh a missing folder costs)', async () => {
    const w = world([]);
    await failure(call(w, policyOf({ rules: [folderRule('Finance')] })).conn.resolveContainer({ ref: 'Finance', field: 'folder' }));
    expect(methodsOf(w)).toEqual(['listContainers', 'resolveContainer', 'resolveContainer']);
    expect(w.calls[2]!.args).toEqual([{ ref: '\u0000', field: 'folder' }]);
  });

  it('the listing a folder rule needs comes before the folder is resolved, so a missing folder costs it too', async () => {
    const policy = policyOf({ rules: [folderRule('Finance'), folderRule('archive')] });
    const without = FOLDERS.filter(([n]) => !n.startsWith('Finance') && n !== 'Archive');
    for (const ref of [{ ref: 'Finance', field: 'folder' }, { ref: 'Finance', field: 'moveTo' }, { role: 'archive' }] as MailContainerRef[]) {
      const calls: string[][] = [];
      for (const w of [world([]), world([], [], without)]) {
        await failure(call(w, policy, { connector: 'graph-mail' }).conn.resolveContainer(ref));
        calls.push(methodsOf(w));
      }
      expect(calls, JSON.stringify(ref)).toEqual([['listContainers', 'resolveContainer'], ['listContainers', 'resolveContainer']]);
    }
  });

  it('a role rule holds for a folder a connector resolves by path without its role (Graph)', async () => {
    const listed: MailContainerDto = { ...containerOf('Junk Email', 'junk', false), local: 'id:J' as LocalId };
    const base = world([]);
    const conn = Object.freeze({
      ...base.conn, listContainers: async () => [listed],
      resolveContainer: async (ref: MailContainerRef) => ('role' in ref ? { ...listed, local: 'wk:junkemail' as LocalId } : { ...listed, role: null }),
    });
    const c = call({ conn, calls: [] }, policyOf({ rules: [folderRule('junk')] }), { connector: 'graph-mail' });
    expect(await failure(c.conn.resolveContainer({ ref: 'Junk Email', field: 'folder' }))).toEqual({ code: 'not_found', detail: { field: 'folder' } });
    // And a path rule holds for the folder resolved by its role, whose local is another one there.
    const byPath = call({ conn, calls: [] }, policyOf({ rules: [folderRule('Junk Email')] }), { connector: 'graph-mail' });
    expect(await failure(byPath.conn.resolveContainer({ role: 'junk' }))).toEqual({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
  });

  it('a draft and a send may save into hidden Drafts and Sent folders; no other tool resolves them', async () => {
    const policy = policyOf({ mode: 'allow', rules: [folderRule('Work', 'allow')] });
    for (const tool of ['mail_draft', 'mail_send']) {
      const c = call(world([]), policy, { tool });
      expect((await c.conn.resolveContainer({ role: 'drafts' })).fullName).toBe('Drafts');
      expect((await c.conn.resolveContainer({ role: 'sent' })).fullName).toBe('Sent Messages');
      expect((await failure(c.conn.resolveContainer({ role: 'trash' }))).code).toBe('unsupported');
      expect(await c.conn.saveDraft!({} as never, { container: { local: box('Drafts') } })).toEqual({ local: id('Drafts', 99) });
    }
    for (const role of ['drafts', 'sent', 'trash', 'archive'] as const) {
      expect((await failure(call(world([]), policy, { tool: 'mail_update' }).conn.resolveContainer({ role }))).code).toBe('unsupported');
    }
  });
});

describe('search', () => {
  it('leaves out what a rule catches; the page has no other trace of it', async () => {
    const w = world(inbox(6, (u) => u % 2 === 0));
    const c = call(w, BLOCK_BANK);
    expect(uids((await c.conn.search(query('INBOX'), first(10))).items)).toEqual([5, 3, 1]);
    expect(methodsOf(w)).toEqual(['search']);
    expect(await c.end()).toEqual({
      level: 'info', event: 'mail_filter', cid: 'cid-test-0001', tool: 'mail_search', account: 'icloud', examined: 6, hidden: 3, undecided: 0, rawPages: 1,
      ai: { asked: 0, cached: 0, failed: 0 },
    });
    expect(c.state.quotaUsed('mf-withheld@m:icloud', 'utc-day')).toBe(3);
    expect(c.sctx.notes!.undecided.size).toBe(0);
  });

  it('refills a short page and returns every visible message of the pages read, with the last page\'s next', async () => {
    const w = world(inbox(60, (u) => u >= 36));
    const got = await call(w, BLOCK_BANK).conn.search(query('INBOX'), first(2));
    expect(uids(got.items)).toEqual([35, 34]);
    expect(got.next).toEqual({ f: 'INBOX', uv: UV, u: 34 });
    // A refill asks for a fuller page than a small limit, so few hidden matches never show as an empty page with a next.
    expect(w.calls.map((x) => (x.args[1] as { limit: number }).limit)).toEqual([2, REFILL_PAGE_MIN]);
    // More than the limit when the page read holds more: the fan-out keeps the surplus.
    expect(uids((await call(world(inbox(12, (u) => u >= 11)), BLOCK_BANK).conn.search(query('INBOX'), first(2))).items)).toEqual([10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  });

  it('a handful of hidden matches looks exactly like none, whatever the limit', async () => {
    const none = await call(world([]), BLOCK_BANK).conn.search(query('INBOX'), first(1));
    for (const n of [1, 5, 40]) for (const limit of [1, 2, 20]) expect(await call(world(inbox(n, () => true)), BLOCK_BANK).conn.search(query('INBOX'), first(limit))).toEqual(none);
  });

  it('following next to the end gives every visible message exactly once', async () => {
    const w = world(inbox(57, (u) => u % 7 !== 0));
    const seen: number[] = [];
    let position: Awaited<ReturnType<MailConnector['search']>>['next'] = null;
    do {
      const page: Awaited<ReturnType<MailConnector['search']>> = await call(w, BLOCK_BANK).conn.search(query('INBOX'), { limit: 3, position });
      seen.push(...uids(page.items));
      position = page.next;
    } while (position !== null);
    expect(seen).toEqual([56, 49, 42, 35, 28, 21, 14, 7]);
  });

  it(`reads at most ${MAX_RAW_PAGES} provider pages, then ends the page short with a next`, async () => {
    const w = world(inbox(200, () => true));
    const c = call(w, BLOCK_BANK);
    const read = 2 + (MAX_RAW_PAGES - 1) * REFILL_PAGE_MIN;
    expect(await c.conn.search(query('INBOX'), first(2))).toEqual({ items: [], next: { f: 'INBOX', uv: UV, u: 201 - read } });
    expect(await c.end()).toMatchObject({ rawPages: MAX_RAW_PAGES, hidden: read });
  });

  it('reads no further page with less than 15 s left', async () => {
    const w = world(inbox(30, () => true));
    expect((await call(w, BLOCK_BANK, { budgetMs: 14_000 }).conn.search(query('INBOX'), first(2))).next).toEqual({ f: 'INBOX', uv: UV, u: 29 });
    expect(methodsOf(w)).toEqual(['search']);
  });

  it('a refill that fails ends the page where the last good one ended; a first page that fails fails', async () => {
    const down = new BridgeError('rate_limited', { reason: 'm365_throttled' });
    const w = world(inbox(30, (u) => u !== 30));
    w.searchError = { after: 1, error: down };
    const got = await call(w, BLOCK_BANK).conn.search(query('INBOX'), first(2));
    expect([uids(got.items), got.next]).toEqual([[30], { f: 'INBOX', uv: UV, u: 29 }]);
    const none = world(inbox(3, () => false));
    none.searchError = { after: 0, error: down };
    await expect(call(none, BLOCK_BANK).conn.search(query('INBOX'), first(2))).rejects.toBe(down);
  });

  it('asks for the preview when a category reads it, and strips it again when the caller asked for none', async () => {
    const w = world(inbox(2, () => false));
    const p = policyOf({ categories: ['medical'] });
    const plain = await call(w, p).conn.search(query('INBOX'), first(5));
    expect(plain.items.map((e) => e.snippet)).toEqual([null, null]);
    expect((w.calls[0]!.args[0] as { includeSnippets: boolean }).includeSnippets).toBe(true);
    expect((await call(w, p).conn.search(query('INBOX', true), first(5))).items.every((e) => e.snippet !== null)).toBe(true);
    // A policy of rules alone asks for nothing more than the caller did.
    const rules = world(inbox(2, () => false));
    await call(rules, BLOCK_BANK).conn.search(query('INBOX'), first(5));
    expect((rules.calls[0]!.args[0] as { includeSnippets: boolean }).includeSnippets).toBe(false);
  });

  it('a hidden folder cannot be searched even by its local id', async () => {
    const w = world([{ folder: 'Finance', uid: 1, from: PAL, subject: 'x' }]);
    expect((await failure(call(w, policyOf({ rules: [folderRule('Finance')] })).conn.search(query('Finance'), first(5)))).code).toBe('not_found');
    expect(methodsOf(w)).toEqual(['listContainers']);
  });

  it('a message whose header the provider did not send is left out as unchecked when a rule reads headers', async () => {
    const w = world([{ folder: 'INBOX', uid: 1, from: BANK, subject: 'x', noHeader: true }, { folder: 'INBOX', uid: 2, from: PAL, subject: 'y' }]);
    const c = call(w, BLOCK_BANK);
    expect(uids((await c.conn.search(query('INBOX'), first(5))).items)).toEqual([2]);
    expect(c.sctx.notes!.undecided.get('icloud')).toBe(1);
    expect(uids((await call(w, policyOf({ rules: [folderRule('Work')] })).conn.search(query('INBOX'), first(5))).items)).toEqual([2, 1]);
  });

  it('a message whose headers cannot be parsed (over the parser\'s 2 MiB) takes the same path, in a search and by id', async () => {
    const w = world([{ folder: 'INBOX', uid: 1, from: BANK, subject: 'x', to: `${'a@y.example, '.repeat(170_000)}b@y.example` }, { folder: 'INBOX', uid: 2, from: PAL, subject: 'y' }]);
    const c = call(w, BLOCK_BANK);
    expect(uids((await c.conn.search(query('INBOX'), first(5))).items)).toEqual([2]);
    expect(c.sctx.notes!.undecided.get('icloud')).toBe(1);
    expect(await failure(call(w, BLOCK_BANK).conn.fetchMessage(id('INBOX', 1), { mode: 'get' }))).toMatchObject({ code: 'upstream_unavailable' });
    expect(methodsOf(w)).not.toContain('fetchMessage');
  });
});

describe('by id: a caught message is a missing message', () => {
  const messages: readonly Msg[] = [
    { folder: 'INBOX', uid: 1, from: PAL, subject: 'hello' }, { folder: 'INBOX', uid: 2, from: BANK, subject: 'statement' }, { folder: 'Finance', uid: 3, from: PAL, subject: 'plan' },
  ];
  const modes = [
    { name: 'get', run: (c: MailConnector, i: LocalId) => c.fetchMessage(i, { mode: 'get' }) },
    { name: 'attachment', run: (c: MailConnector, i: LocalId) => c.fetchMessage(i, { mode: 'attachment' }) },
    { name: 'reply', run: (c: MailConnector, i: LocalId) => c.fetchMessage(i, { mode: 'original', field: 'replyToId' }) },
    { name: 'forward', run: (c: MailConnector, i: LocalId) => c.fetchMessage(i, { mode: 'original', field: 'forwardId' }) },
    { name: 'thread', run: (c: MailConnector, i: LocalId) => c.threadRef!(i) },
  ] as const;

  for (const m of modes) {
    it(`${m.name}: visible runs the real method after one describe; hidden and deleted answer the same through the same calls`, async () => {
      const seen = world(messages);
      await m.run(call(seen, BLOCK_BANK).conn, id('INBOX', 1));
      expect(methodsOf(seen)).toEqual(['describe', m.name === 'thread' ? 'threadRef' : 'fetchMessage']);
      const caught = world(messages);
      const gone = world(messages.filter((x) => x.uid !== 2));
      const a = await failure(m.run(call(caught, BLOCK_BANK).conn, id('INBOX', 2)));
      const b = await failure(m.run(call(gone, BLOCK_BANK).conn, id('INBOX', 2)));
      expect(a).toEqual(b);
      expect(a.code).toBe('not_found');
      expect(caught.calls).toEqual(gone.calls);
      expect(methodsOf(caught)).toEqual(['describe']);
    });

    it(`${m.name}: an id in a hidden mailbox answers as if the mailbox did not exist: a message there, none there, a made-up validity`, async () => {
      const policy = policyOf({ rules: [folderRule('Finance')] });
      const missing = await failure(m.run(call(world([], [], FOLDERS.filter(([n]) => !n.startsWith('Finance'))), policy).conn, id('Finance', 3)));
      for (const i of [id('Finance', 3), id('Finance', 4), id('Finance', 3, 1)]) expect(await failure(m.run(call(world(messages), policy).conn, i))).toEqual(missing);
    });
  }

  it('an absent id keeps the connector\'s own distinctions: a changed validity is stale, a missing mailbox says so', async () => {
    const get = (i: LocalId) => failure(call(world(messages), BLOCK_BANK).conn.fetchMessage(i, { mode: 'get' }));
    expect(await get(id('INBOX', 1, 6))).toEqual({ code: 'stale_id', detail: {} });
    expect(await get(id('Nowhere', 1))).toEqual({ code: 'not_found', detail: { reason: 'mailbox' } });
    expect(await get(id('INBOX', 77))).toEqual({ code: 'not_found', detail: {} });
  });

  it('a reply reads the original and then its thread with one describe', async () => {
    const w = world(messages);
    const c = call(w, BLOCK_BANK, { tool: 'mail_draft' });
    await c.conn.fetchMessage(id('INBOX', 1), { mode: 'original', field: 'replyToId' });
    await c.conn.threadRef!(id('INBOX', 1));
    expect(methodsOf(w)).toEqual(['describe', 'fetchMessage', 'threadRef']);
    expect(w.calls[0]!.args).toEqual([[id('INBOX', 1)], { snippets: false, mode: 'original', field: 'replyToId' }]);
  });

  it('a failing describe is the call\'s error, for a message that exists and one that does not', async () => {
    const down = new BridgeError('upstream_unavailable', { reason: 'timeout' });
    const base = world(messages);
    const conn = Object.freeze({ ...base.conn, describe: async () => { throw down; } });
    for (const u of [1, 2, 77]) await expect(call({ conn, calls: [] }, BLOCK_BANK).conn.fetchMessage(id('INBOX', u), { mode: 'get' })).rejects.toBe(down);
    expect(methodsOf(base)).toEqual([]);
  });

  it('a describe that answers for other ids is refused', async () => {
    const base = world(messages);
    const conn = Object.freeze({ ...base.conn, describe: async () => base.conn.describe!([id('INBOX', 1)], { snippets: false, mode: 'get' }) });
    expect(await failure(call({ conn, calls: [] }, BLOCK_BANK).conn.fetchMessage(id('INBOX', 2), { mode: 'get' })))
      .toEqual({ code: 'upstream_unavailable', detail: { reason: 'connector_output_invalid' } });
  });

  it('a connector without describe: every by-id call is unchecked and nothing is read or written', async () => {
    const w = world(messages, ['describe']);
    const c = call(w, BLOCK_BANK);
    for (const m of modes) expect(await failure(m.run(c.conn, id('INBOX', 1)))).toEqual(UNCHECKED);
    expect(await failure(c.conn.update!([id('INBOX', 1)], { markRead: true }))).toEqual(UNCHECKED);
    expect(methodsOf(w)).toEqual([]);
    expect(await c.end()).toMatchObject({ reason: 'describe_missing' });
  });
});

describe('update', () => {
  const messages = [...inbox(5, (u) => u === 2 || u === 4)];

  it('only visible ids reach the connector; the others come back in place as what a missing id gets', async () => {
    const w = world(messages);
    const c = call(w, BLOCK_BANK, { tool: 'mail_update' });
    const ids = [id('INBOX', 4), id('INBOX', 5), id('INBOX', 77), id('INBOX', 1, 6), id('INBOX', 1), id('INBOX', 2)];
    const missing = (local: LocalId, error: string) => ({ local, ok: false, newLocal: null, error });
    const done = (local: LocalId) => ({ local, ok: true, newLocal: null, error: null });
    expect(await c.conn.update!(ids, { markRead: true }, { destinations: { x: null } })).toEqual({
      results: [missing(ids[0]!, 'not_found'), done(ids[1]!), missing(ids[2]!, 'not_found'), missing(ids[3]!, 'stale_id'), done(ids[4]!), missing(ids[5]!, 'not_found')],
      firstFatal: null,
    });
    expect(w.calls).toEqual([
      { method: 'describe', args: [ids, { snippets: false, mode: 'update' }] },
      { method: 'update', args: [[ids[1], ids[4]], { markRead: true }, { destinations: { x: null } }] },
    ]);
  });

  it('with no visible id the connector\'s update never runs', async () => {
    const w = world(messages);
    expect(await call(w, BLOCK_BANK).conn.update!([id('INBOX', 2), id('INBOX', 77)], { flagged: true }))
      .toEqual({ results: [2, 77].map((u) => ({ local: id('INBOX', u), ok: false, newLocal: null, error: 'not_found' })), firstFatal: null });
    expect(methodsOf(w)).toEqual(['describe']);
  });

  it('one id that cannot be judged fails the whole call before any write', async () => {
    const w = world([...messages, { folder: 'INBOX', uid: 9, from: PAL, subject: 'x', noHeader: true }]);
    expect(await failure(call(w, BLOCK_BANK).conn.update!([id('INBOX', 5), id('INBOX', 9)], { markRead: true }))).toEqual(UNCHECKED);
    expect(methodsOf(w)).toEqual(['describe']);
  });

  it('the connector\'s first fatal error is passed on', async () => {
    const base = world(messages);
    const firstFatal = { code: 'rate_limited' as const, detail: { reason: 'gmail_throttled' } };
    const conn = Object.freeze({ ...base.conn, update: async (ids: readonly LocalId[]) => ({ results: ids.map((local) => ({ local, ok: false, newLocal: null, error: 'rate_limited' as const })), firstFatal }) });
    expect((await call({ conn, calls: [] }, BLOCK_BANK).conn.update!([id('INBOX', 5), id('INBOX', 2)], { markRead: true })).firstFatal).toEqual(firstFatal);
  });
});

describe('the model', () => {
  const messages: readonly Msg[] = [{ folder: 'INBOX', uid: 1, from: PAL, subject: 'quiet lamp' }, { folder: 'INBOX', uid: 2, from: PAL, subject: 'striped zebra' }];
  const get = (c: Call, u: number) => c.conn.fetchMessage(id('INBOX', u), { mode: 'get' });

  it('hides what it scores above the threshold, in a search and by id; a second call takes the answers from the cache', async () => {
    const ai = scored();
    const state = new FakeState();
    const c = call(world(messages), ASK, { ai, state });
    expect(uids((await c.conn.search(query('INBOX'), first(5))).items)).toEqual([1]);
    expect(await c.end()).toMatchObject({ examined: 2, hidden: 1, undecided: 0, ai: { asked: 2, cached: 0, failed: 0 } });
    const again = call(world(messages), ASK, { ai, state });
    await expect(get(again, 1)).resolves.toBeDefined();
    expect(await failure(get(again, 2))).toEqual({ code: 'not_found', detail: {} });
    expect(await again.end()).toMatchObject({ ai: { asked: 0, cached: 2, failed: 0 } });
    expect(ai.calls).toHaveLength(2);
  });

  it('is not asked about what a rule already hides', async () => {
    const c = call(world(messages), policyOf({ ...ASK, rules: [block('address', PAL)] }), { ai: FakeAi.forbidden() });
    expect((await c.conn.search(query('INBOX'), first(5))).items).toEqual([]);
    expect(await c.end()).toMatchObject({ hidden: 2, undecided: 0, ai: { asked: 0, cached: 0, failed: 0 } });
  });

  it('a refill stops before the call\'s share of model calls could run out, so no message is lost as unchecked', async () => {
    const many = Array.from({ length: 200 }, (_, i): Msg => ({ folder: 'INBOX', uid: i + 1, from: PAL, subject: `zebra ${i + 1}` }));
    const c = call(world(many), ASK, { ai: scored() });
    expect(await c.conn.search(query('INBOX'), first(40))).toEqual({ items: [], next: { f: 'INBOX', uv: UV, u: 121 } });
    expect(await c.end()).toMatchObject({ rawPages: 2, hidden: 80, undecided: 0 });
  });

  /** A search leaves the message out and says so; a by-id call answers the unavailable answer; nothing is written. */
  async function failsClosed(o: CallOptions, reason: string): Promise<void> {
    __closeCircuitForTest();
    const w = world(messages);
    const c = call(w, ASK, o);
    const got = await c.conn.search(query('INBOX'), first(5));
    expect(got.items).toEqual([]);
    expect(c.sctx.notes!.undecided.get('icloud')).toBe(2);
    expect(await c.end()).toMatchObject({ undecided: 2, hidden: 0, reason });
  }
  async function byIdFailsClosed(o: () => CallOptions): Promise<void> {
    __closeCircuitForTest();
    const w = world(messages);
    expect(await failure(get(call(w, ASK, o()), 1))).toEqual(UNCHECKED);
    __closeCircuitForTest();
    expect(await failure(call(w, ASK, o()).conn.update!([id('INBOX', 1)], { markRead: true }))).toEqual(UNCHECKED);
    expect(methodsOf(w).filter((m) => m !== 'describe')).toEqual([]);
  }

  for (const name of Object.keys(AI_FAILURES) as AiFailure[]) {
    it(`fails closed when the binding throws: ${name}`, async () => {
      const reason = name.startsWith('quota') ? 'quota' : name.startsWith('busy') || name === 'rate_limit' ? 'busy' : 'model';
      await failsClosed({ ai: new FakeAi().failAlways(name) }, reason);
      await byIdFailsClosed(() => ({ ai: new FakeAi().failAlways(name) }));
    });
  }
  for (const name of Object.keys(MALFORMED_ANSWERS) as MalformedAnswer[]) {
    it(`fails closed on a malformed answer: ${name}`, async () => {
      await failsClosed({ ai: new FakeAi().answerNext(name, 9) }, 'malformed');
      await byIdFailsClosed(() => ({ ai: new FakeAi().answerNext(name, 9) }));
    });
  }

  it('fails closed without the binding', async () => {
    await failsClosed({ ai: null }, 'binding_missing');
    await byIdFailsClosed(() => ({ ai: null }));
  });

  it('fails closed when the model does not answer in time', async () => {
    await failsClosed({ ai: new FakeAi().hangNext(9) }, 'timeout');
  }, 10_000);

  it('fails closed when the budget is spent: the global one and the account\'s own', async () => {
    await failsClosed({ ai: FakeAi.forbidden(), settings: { dailyCalls: 0 } }, 'budget');
    await byIdFailsClosed(() => ({ ai: FakeAi.forbidden(), settings: { dailyCalls: 0 } }));
    const own = call(world(messages), policyOf({ ...ASK, aiDailyCalls: 0 }), { ai: FakeAi.forbidden() });
    expect((await own.conn.search(query('INBOX'), first(5))).items).toEqual([]);
  });

  it('fails closed when the store fails, or refuses the counter\'s key (a Durable Object of an older deploy)', async () => {
    for (const error of [() => new Error('down'), () => new BridgeError('internal', { reason: 'invalid_argument' })]) {
      const state = new FakeState();
      state.failNext('consumeQuotas', 99, error);
      await failsClosed({ ai: FakeAi.forbidden(), state }, 'budget');
    }
  });

  it('a failed cache read or write costs budget, not safety', async () => {
    const read = new FakeState();
    read.failNext('cacheGet');
    const a = call(world(messages), ASK, { ai: scored(), state: read });
    expect(uids((await a.conn.search(query('INBOX'), first(5))).items)).toEqual([1]);
    expect(await a.end()).toMatchObject({ reason: 'cache_read_failed', undecided: 0 });
    const write = new FakeState();
    write.failNext('cachePut');
    const b = call(world(messages), ASK, { ai: scored(), state: write });
    expect(uids((await b.conn.search(query('INBOX'), first(5))).items)).toEqual([1]);
    expect(await b.end()).toMatchObject({ reason: 'cache_write_failed', undecided: 0 });
  });

  it('an outage stops the refill after the page that met it', async () => {
    const many = Array.from({ length: 30 }, (_, i): Msg => ({ folder: 'INBOX', uid: i + 1, from: PAL, subject: `lamp ${i + 1}` }));
    const w = world(many);
    await call(w, ASK, { ai: new FakeAi().failAlways('busy') }).conn.search(query('INBOX'), first(5));
    expect(methodsOf(w)).toEqual(['search']);
  });

  it('in a known outage a hidden, a rule-hidden and a missing id all answer the same; one known to be visible still opens', async () => {
    const state = new FakeState();
    const policy = policyOf({ ...ASK, rules: [block('address', BANK)] });
    const mail = [...messages, { folder: 'INBOX', uid: 3, from: BANK, subject: 'statement' }];
    const warm = call(world(mail), policy, { ai: scored(), state });
    await warm.conn.search(query('INBOX'), first(5));
    await warm.end();
    const outages: readonly (() => CallOptions)[] = [
      () => ({ ai: null, state }),
      () => ({ ai: FakeAi.forbidden(), state, settings: { dailyCalls: 0 } }),
      () => ({ ai: FakeAi.forbidden(), state, budgetMs: 9_000 }),
    ];
    // Without the binding the cache cannot be keyed, so even the visible message is unchecked there.
    for (const [n, o] of outages.entries()) {
      for (const u of [2, 3, 77]) expect(await failure(get(call(world(mail), policy, o()), u)), `outage ${n} uid ${u}`).toEqual(UNCHECKED);
      if (n > 0) await expect(get(call(world(mail), policy, o()), 1)).resolves.toBeDefined();
    }
    // An open circuit: the call after the one in which three checks in a row failed.
    await call(world([8, 9, 10].map((uid) => ({ folder: 'INBOX', uid, from: PAL, subject: `new lamp ${uid}` }))), policy, { ai: new FakeAi().failAlways('busy') }).conn.search(query('INBOX'), first(5));
    for (const u of [2, 3, 77]) expect(await failure(get(call(world(mail), policy, { ai: FakeAi.forbidden(), state }), u))).toEqual(UNCHECKED);
  });
});

describe('a filter that cannot be applied', () => {
  for (const [view, hint] of [[UNREADABLE_SECTION, MAIL_FILTER_HINT], [UNREADABLE_SETTINGS, MAIL_FILTER_UNKNOWN_HINT]] as const) {
    it(`${view.cause}: every method that reads or names stored mail refuses before the connector; a draft can still be saved`, async () => {
      const w = world([{ folder: 'INBOX', uid: 1, from: PAL, subject: 'x' }]);
      const refused: Failure = { code: 'upstream_unavailable', detail: { reason: 'mail_filter_unavailable', hint } };
      const c = call(w, newFilterPolicy(), { view, tool: 'mail_get' }).conn;
      for (const run of [
        () => c.listContainers(), () => c.resolveContainer({ role: 'drafts' }), () => c.search(query('INBOX'), first(5)), () => c.fetchMessage(id('INBOX', 1), { mode: 'get' }),
        () => c.threadRef!(id('INBOX', 1)), () => c.update!([id('INBOX', 1)], { markRead: true }),
      ]) expect(await failure(run())).toEqual(refused);
      expect(w.calls).toEqual([]);
      const s = call(w, newFilterPolicy(), { view, tool: 'mail_send' });
      expect(await s.conn.listContainers()).toEqual([]);
      expect((await s.conn.resolveContainer({ role: 'drafts' })).fullName).toBe('Drafts');
      expect(await failure(s.conn.resolveContainer({ role: 'inbox' }))).toEqual(refused);
      expect(await failure(s.conn.fetchMessage(id('INBOX', 1), { mode: 'original', field: 'replyToId' }))).toEqual(refused);
      await expect(s.conn.saveDraft!({} as never, { container: { local: box('Drafts') } })).resolves.toBeDefined();
      expect(await s.end()).toMatchObject({ reason: 'section_unreadable', examined: 0 });
    });
  }
});

describe('the end of a call', () => {
  it('one log line and one counter add, however often it is ended; no mail text, address, folder or id in the line', async () => {
    const w = world([{ folder: 'Work', uid: 41, from: BANK, subject: 'secretword' }]);
    const c = call(w, policyOf({ rules: [block('address', BANK), folderRule('Finance')] }));
    await c.conn.search(query('Work'), first(5));
    await failure(c.conn.fetchMessage(id('Work', 41), { mode: 'get' }));
    await c.end();
    await endMailFilter(c.conn as Checked<MailConnector>);
    expect(c.lines).toHaveLength(1);
    for (const x of ['secretword', BANK, 'bank.example', 'Work', 'Finance', id('Work', 41), box('Work')]) expect(c.lines[0]).not.toContain(x);
    expect(c.state.calls.filter((x) => x.method === 'consumeQuotas')).toEqual([{ method: 'consumeQuotas', args: [[{ key: 'mf-withheld@m:icloud', amount: 2, limit: null }]] }]);
  });

  it('a call that hid nothing touches no storage', async () => {
    const c = call(world(inbox(3, () => false)), BLOCK_BANK);
    await c.conn.search(query('INBOX'), first(5));
    await c.end();
    expect(c.state.calls).toEqual([]);
  });

  it('a failing counter changes nothing', async () => {
    const state = new FakeState();
    state.failNext('consumeQuotas', 9);
    const c = call(world(inbox(3, () => true)), BLOCK_BANK, { state });
    await c.conn.search(query('INBOX'), first(5));
    expect(await c.end()).toMatchObject({ hidden: 3 });
  });
});
