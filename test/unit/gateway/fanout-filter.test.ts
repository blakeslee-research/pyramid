// The mail filter as the fan-out and the tool layer show it (src/gateway/fanout.ts, src/gateway/tools.ts, src/mcp/tools/account.ts):
//  - a source in which messages could not be checked is `truncated` with one fixed reason and hint, `partial` is true, for one
//    target too, and only for its own account; its items and its paging are unchanged;
//  - a page longer than the limit (the filter's refill) keeps its surplus for the next page;
//  - a search cursor is bound to the filter: taken under one filter it is refused under another, and with no filter stored
//    its query hash is what it always was;
//  - account_info says `mailFilter: true` for the accounts a filter applies to, and nothing otherwise.
import { afterEach, describe, expect, it } from 'vitest';
import type { GatewayBinding } from '../../../src/config/schema';
import type { ServiceContext } from '../../../src/core/context';
import type { Logger } from '../../../src/core/log';
import type { VisibleBinding } from '../../../src/gateway/accounts';
import { cursorQueryHash } from '../../../src/gateway/cursors';
import { MAIL_FILTER_SOURCE_HINT, runFanout } from '../../../src/gateway/fanout';
import { __setEntriesForTest, type FanoutSpec, type SourcePage, type ToolCall } from '../../../src/gateway/tools';
import { newFilterPolicy, newMailFilterItems, type FilterPolicy, type MailFilterItems } from '../../../src/settings/mail-filter-doc';
import { resetSettingsCache } from '../../../src/settings/store';
import { fakeEnvelope } from '../../fakes/fake-entries';
import { callTool, enveloped, errorOf, harness, linkedHarness, resetSeam, type Harness } from '../mcp/helpers';

afterEach(() => resetSeam());

const SILENT: Logger = { info: () => undefined, warn: () => undefined, error: () => undefined };
const vb = (account: string): VisibleBinding => Object.freeze({
  account, label: `Label ${account}`, tags: ['personal'], address: null, category: 'mail' as const, binding: { connector: 'test' } as unknown as GatewayBinding,
  ops: { read: true, write: false, send: false }, readOnly: false, draftOnly: false,
});
const base = (notes: boolean): ServiceContext => ({
  correlationId: 'cid-fanout', deadlineAt: Date.now() + 120_000, signal: new AbortController().signal, log: SILENT, ...(notes ? { notes: { undecided: new Map() } } : {}),
});

interface Item { readonly id: string; readonly received: string }
const item = (id: string, minute: number): Item => ({ id, received: new Date(Date.UTC(2026, 11, 30, 0, minute)).toISOString() });
type Page = (account: string, position: string | null, sctx: ServiceContext) => SourcePage<Item>;
const run = (page: Page, accounts: readonly string[], sctx: ServiceContext, limit = 2, parts: Parameters<typeof runFanout>[3] = null) => runFanout<Record<string, unknown>, Item>({
  targeting: 'fanout', merge: { key: 'received', dir: 'desc', compare: 'instant' }, name: 'mail_search', category: 'mail', op: 'read',
  page: async (_input: unknown, call: ToolCall, req: { position: string | null }) => page(call.target!.account, req.position, call.sctx),
} as unknown as FanoutSpec<Record<string, unknown>, Item>, {}, accounts.map(vb), parts, limit, (target, own) => ({ target, sctx: own }) as unknown as ToolCall, sctx);
const note = (sctx: ServiceContext, account: string, n: number): void => { sctx.notes!.undecided.set(account, n); };

const UNCHECKED = { status: 'truncated', code: 'upstream_unavailable', reason: 'mail_filter_unavailable', hint: MAIL_FILTER_SOURCE_HINT, more: true };

describe('a source with messages that could not be checked', () => {
  it('one target: truncated with the fixed reason and hint, more: true even at the end; its items are kept', async () => {
    const out = await run((a, _p, sctx) => { note(sctx, a, 3); return { items: [item('a1', 5)], next: null }; }, ['a'], base(true));
    expect(out.items.map((i) => i.id)).toEqual(['a1']);
    expect(out.sources).toEqual([{ account: 'a', label: 'Label a', tags: ['personal'], returned: 1, ...UNCHECKED }]);
    expect(out.parts).toEqual({ a: { pos: null, skip: 0, done: true } });
  });

  it('several targets: only that account\'s source says so, whichever source ran last', async () => {
    const out = await run((a, _p, sctx) => {
      if (a === 'b') note(sctx, 'b', 1);
      return { items: a === 'b' ? [] : [item(`${a}1`, 5)], next: null };
    }, ['a', 'b', 'c'], base(true), 5);
    expect(out.sources.map((s) => [s.account, s.status, s.returned])).toEqual([['a', 'ok', 1], ['b', 'truncated', 0], ['c', 'ok', 1]]);
    expect(out.sources[1]).toMatchObject(UNCHECKED);
  });

  it('the hint is the fixed text', () => {
    expect(MAIL_FILTER_SOURCE_HINT).toBe('Some emails could not be checked by the owner\'s mail filter right now and are not shown. Search again later, or tell the owner.');
  });

  it('without notes, or with none for the account, a source is what it always was', async () => {
    const page: Page = (a) => ({ items: [item(`${a}1`, 5)], next: null });
    const plain = await run(page, ['a', 'b'], base(false));
    expect(await run(page, ['a', 'b'], base(true))).toEqual(plain);
    expect(plain.sources.map((s) => s.status)).toEqual(['ok', 'ok']);
  });
});

describe('a page longer than the limit', () => {
  it('gives every item once: the surplus is the next page, from the same position', async () => {
    const pages: Record<string, SourcePage<Item>> = {
      first: { items: [item('1', 9), item('2', 8), item('3', 7)], next: 'p' }, p: { items: [item('4', 6)], next: null },
    };
    const asked: (string | null)[] = [];
    const page: Page = (_a, position) => { asked.push(position); return pages[position ?? 'first']!; };
    const one = await run(page, ['a'], base(true));
    expect([one.items.map((i) => i.id), one.parts.a]).toEqual([['1', '2'], { pos: null, skip: 2, done: false }]);
    const two = await run(page, ['a'], base(true), 2, one.parts);
    expect([two.items.map((i) => i.id), two.parts.a]).toEqual([['3'], { pos: 'p', skip: 0, done: false }]);
    const three = await run(page, ['a'], base(true), 2, two.parts);
    expect([three.items.map((i) => i.id), three.parts.a!.done]).toEqual([['4'], true]);
    expect(asked).toEqual([null, null, 'p']);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Through the handler

/** Stores `items` as the mail filter section (the rest of the document stays), or removes the section. */
async function storeSection(h: Harness, items: MailFilterItems | null): Promise<void> {
  const head = await h.state.settingsGet(-1);
  const text = 'doc' in head ? head.doc : '';
  const doc = (text === '' ? { v: 1, sections: {} } : JSON.parse(text)) as { v: 1; sections: Record<string, unknown> };
  if (items === null) delete doc.sections.mailFilter;
  else doc.sections.mailFilter = { minReader: 1, items };
  await h.state.settingsApply(head.rev, JSON.stringify(doc), 'seed', null);
  resetSettingsCache();
}
/** Stores a readable filter whose defaults are `policy`, or removes the section. */
const storeFilter = (h: Harness, policy: Partial<FilterPolicy> | null): Promise<void> =>
  storeSection(h, policy === null ? null : { ...newMailFilterItems(), defaults: { ...newFilterPolicy(), ...policy } });
const HIDE = { rules: [{ kind: 'domain' as const, value: 'bank.example', effect: 'block' as const, field: 'from' as const }] };

describe('the search answer', () => {
  it('one account with unchecked messages: partial is true', async () => {
    const h = harness();
    await storeFilter(h, HIDE);
    const factory = h.fake.factory();
    __setEntriesForTest((deps, sctx) => { note(sctx, 'icloud', 1); return factory(deps, sctx); });
    const { result } = enveloped(await callTool(h, 'mail_search', {}));
    expect(result.partial).toBe(true);
    expect(result.items).toHaveLength(1);
    expect(result.sources[0]).toMatchObject({ account: 'icloud', ...UNCHECKED });
  });

  it('no filter stored: the context carries no notes at all', async () => {
    const h = harness();
    const factory = h.fake.factory();
    let seen: unknown = 'unset';
    __setEntriesForTest((deps, sctx) => { seen = [sctx.notes, deps.mailFilter]; return factory(deps, sctx); });
    expect(enveloped(await callTool(h, 'mail_search', {})).result.partial).toBe(false);
    expect(seen).toEqual([undefined, null]);
  });
});

describe('a cursor is bound to the filter', () => {
  const paged = (h: Harness): void => { h.fake.mail.impl.search = async () => ({ items: [fakeEnvelope()], nextCursor: 'legacy-position' }); };
  const cursorOf = async (h: Harness): Promise<string> => enveloped(await callTool(h, 'mail_search', { text: 'x' })).result.nextCursor as string;

  it('refused after the filter changes, is added or is removed; accepted while it stays', async () => {
    const states: (Partial<FilterPolicy> | null)[] = [null, HIDE, { ...HIDE, categories: ['medical'] }];
    for (const taken of states) {
      for (const used of states) {
        const h = harness();
        paged(h);
        await storeFilter(h, taken);
        const cursor = await cursorOf(h);
        await storeFilter(h, used);
        const r = await callTool(h, 'mail_search', { text: 'x', cursor });
        if (used === taken) expect(r.isError, JSON.stringify(r)).not.toBe(true);
        else expect(errorOf(r)).toMatchObject({ code: 'invalid_input', field: 'cursor' });
        resetSeam();
      }
    }
  });

  it('with no filter stored the query hash is exactly the one of before', async () => {
    const h = harness();
    paged(h);
    await cursorOf(h);
    const put = h.state.calls.find((c) => c.method === 'cursorPut')!;
    expect(put.args[2]).toBe(await cursorQueryHash('mail_search', { folder: { role: 'inbox' }, text: 'x' }, ['icloud']));
  });
});

describe('account_info', () => {
  const rows = async (h: Harness): Promise<Record<string, unknown>[]> => {
    const doc = JSON.parse((await callTool(h, 'account_info', {})).content[0]!.text) as { accounts?: Record<string, unknown>[]; result?: { accounts: Record<string, unknown>[] } };
    return doc.accounts ?? doc.result!.accounts;
  };

  it('mailFilter: true on every account a filter applies to; without one, or with one that catches nothing, no row changes', async () => {
    const h = await linkedHarness();
    const before = await rows(h);
    expect(before.length).toBe(3);
    expect(before.every((r) => !('mailFilter' in r))).toBe(true);
    await storeFilter(h, {});
    expect(await rows(h)).toEqual(before);
    await storeFilter(h, HIDE);
    expect(await rows(h)).toEqual(before.map((r) => ({ ...r, mailFilter: true })));
  });

  it('an account with its own policy is told apart from the defaults', async () => {
    const h = await linkedHarness();
    await storeSection(h, { ...newMailFilterItems(), accounts: { gmail: { ...newFilterPolicy(), ...HIDE } } });
    expect((await rows(h)).filter((r) => r.mailFilter === true).map((r) => r.account)).toEqual(['gmail']);
  });
});
