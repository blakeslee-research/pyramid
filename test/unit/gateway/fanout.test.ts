// src/gateway/fanout.ts (D6b; GATEWAY-DESIGN §9.5, §9.6; plan §3): SEC-87. At most 4 sources in flight; one target runs
// with the call's own context (today's deadline, no reserve), several get min(deadline − 5 s, admitted + 45 s), each with
// its own abort signal; each
// source is asked for `limit` and a k-way merge keeps the top `limit` (mail by server-received time, ties by account then
// id); a hostile oversized source is cut to `truncated` without failing the call; one source never fails another; the
// call fails only when every source failed (one target: its error unchanged; several: the first in target order). And a
// seeded property: paging through `parts` under random failures returns every item exactly once, in merge order.
import { describe, expect, it } from 'vitest';
import type { GatewayBinding } from '../../../src/config/schema';
import type { ServiceContext } from '../../../src/core/context';
import { BridgeError } from '../../../src/core/errors';
import type { Logger } from '../../../src/core/log';
import type { VisibleBinding } from '../../../src/gateway/accounts';
import {
  FANOUT_ITEM_BUDGET, hasMore, MAX_POSITION_CHARS, runFanout, type CursorPart,
} from '../../../src/gateway/fanout';
import type { FanoutSpec, MergeSpec, SourcePage, ToolCall } from '../../../src/gateway/tools';

const SILENT: Logger = { info: () => undefined, warn: () => undefined, error: () => undefined };

function vb(account: string, tags: string[] = ['personal']): VisibleBinding {
  return Object.freeze({
    account, label: `Label ${account}`, tags, address: null, category: 'mail' as const, binding: { connector: 'test' } as unknown as GatewayBinding,
    ops: { read: true, write: false, send: false }, readOnly: false, draftOnly: false,
  });
}

function base(budgetMs = 120_000, controller = new AbortController()): ServiceContext {
  return { correlationId: 'cid-fanout', deadlineAt: Date.now() + budgetMs, signal: controller.signal, log: SILENT };
}

/** The ToolCall each source gets: the binding and its own service context (what the test pages read). */
interface TestCall extends ToolCall { readonly vb: VisibleBinding }
const mk = (v: VisibleBinding, sctx: ServiceContext): ToolCall => ({ vb: v, sctx, target: v, deps: null, scope: null, log: SILENT } as unknown as TestCall);

interface Item { id: string; received: string; account?: string }
const MAIL_MERGE: MergeSpec = { key: 'received', dir: 'desc', compare: 'instant' };

type PageFn = (account: string, req: { limit: number; position: string | null }, call: TestCall) => Promise<SourcePage<Item>>;
function spec(page: PageFn, merge: MergeSpec = MAIL_MERGE): FanoutSpec<Record<string, unknown>, Item> {
  return {
    targeting: 'fanout', merge, name: 'mail_search', category: 'mail', op: 'read',
    page: (_input: unknown, call: ToolCall, req: { limit: number; position: string | null }) => page((call as TestCall).vb.account, req, call as TestCall),
  } as unknown as FanoutSpec<Record<string, unknown>, Item>;
}

/** A source over a fixed list, offset-paged with legacy positions `o:<n>` (the shape of today's DAV offsets). */
function listSource(lists: Record<string, Item[]>, asked?: { account: string; limit: number; position: string | null }[]): PageFn {
  return async (account, req) => {
    asked?.push({ account, ...req });
    const all = lists[account] ?? [];
    const from = req.position === null ? 0 : Number(req.position.slice(2));
    const items = all.slice(from, from + req.limit);
    return { items, next: from + req.limit < all.length ? `o:${from + req.limit}` : null };
  };
}

const at = (minute: number): string => new Date(Date.UTC(2026, 10, 17, 0, minute)).toISOString();
const item = (id: string, minute: number): Item => ({ id, received: at(minute) });

function caughtAsync(p: Promise<unknown>): Promise<unknown> {
  return p.then(() => { throw new Error('expected a rejection'); }, (e: unknown) => e);
}

describe('merge and limit', () => {
  it('k-way merge on received (newest first); ties by account, then id; `account` appended as the last key', async () => {
    const lists = {
      icloud: [item('i1', 50), item('i2', 30), item('i3', 10)],
      m365: [item('m1', 40), item('m2', 30), item('m3', 5)],
      gmail: [item('g1', 60), item('g2', 30)],
    };
    const asked: { account: string; limit: number; position: string | null }[] = [];
    const out = await runFanout(spec(listSource(lists, asked)), {}, [vb('icloud'), vb('m365'), vb('gmail')], null, 5, mk, base());
    expect(out.items.map((i) => i.id)).toEqual(['g1', 'i1', 'm1', 'g2', 'i2']);
    expect(Object.keys(out.items[0]!)).toEqual(['id', 'received', 'account']);
    expect(out.items.map((i) => i.account)).toEqual(['gmail', 'icloud', 'm365', 'gmail', 'icloud']);
    expect(asked.map((a) => [a.account, a.limit, a.position])).toEqual(expect.arrayContaining([['icloud', 5, null], ['m365', 5, null], ['gmail', 5, null]]));
    expect(out.sources).toEqual([
      { account: 'icloud', label: 'Label icloud', tags: ['personal'], status: 'ok', returned: 2, more: true },
      { account: 'm365', label: 'Label m365', tags: ['personal'], status: 'ok', returned: 1, more: true },
      { account: 'gmail', label: 'Label gmail', tags: ['personal'], status: 'ok', returned: 2, more: false },
    ]);
    expect(out.parts).toEqual({
      icloud: { pos: null, skip: 2, done: false }, m365: { pos: null, skip: 1, done: false }, gmail: { pos: null, skip: 0, done: true },
    });
    expect(hasMore(out.parts)).toBe(true);
  });

  it('the next page resumes each source at page start + skip, and a used-up page moves to its next position', async () => {
    const lists = { a: [item('a1', 9), item('a2', 8), item('a3', 7)], b: [item('b1', 1)] };
    const s = spec(listSource(lists));
    const p1 = await runFanout(s, {}, [vb('a'), vb('b')], null, 2, mk, base());
    expect(p1.items.map((i) => i.id)).toEqual(['a1', 'a2']);
    expect(p1.parts).toEqual({ a: { pos: 'o:2', skip: 0, done: false }, b: { pos: null, skip: 0, done: false } });
    const p2 = await runFanout(s, {}, [vb('a'), vb('b')], p1.parts, 2, mk, base());
    expect(p2.items.map((i) => i.id)).toEqual(['a3', 'b1']);
    expect(hasMore(p2.parts)).toBe(false);
    expect(p2.sources.map((x) => x.more)).toEqual([false, false]);
  });

  it('a done source is not asked again and reports returned 0, more false', async () => {
    const asked: { account: string; limit: number; position: string | null }[] = [];
    const out = await runFanout(spec(listSource({ a: [item('a1', 1)], b: [item('b1', 2)] }, asked)), {}, [vb('a'), vb('b')],
      { a: { pos: null, skip: 0, done: true }, b: { pos: null, skip: 0, done: false } }, 5, mk, base());
    expect(asked.map((x) => x.account)).toEqual(['b']);
    expect(out.sources[0]).toMatchObject({ account: 'a', status: 'ok', returned: 0, more: false });
  });

  it('collated and none merges; a missing key sorts last', async () => {
    const names = { a: [{ id: '1', fullName: 'émile' }, { id: '2', fullName: 'Zoe' }], b: [{ id: '3', fullName: 'Adam' }, { id: '4' }] } as unknown as Record<string, Item[]>;
    const col = await runFanout(spec(listSource(names), { key: 'fullName', dir: 'asc', compare: 'collated' }), {}, [vb('a'), vb('b')], null, 4, mk, base());
    expect(col.items.map((i) => i.id)).toEqual(['3', '1', '2', '4']);
    const none = await runFanout(spec(listSource(names), { key: 'x', dir: 'asc', compare: 'none' }), {}, [vb('b'), vb('a')], null, 3, mk, base());
    expect(none.items.map((i) => i.id)).toEqual(['3', '4', '1']);
  });

  it('events merge on start.dateTime ?? start.date (an all-day event compares by its date)', async () => {
    const ev = (id: string, start: Record<string, string>): Item => ({ id, start } as unknown as Item);
    const lists = {
      a: [ev('a1', { date: '2026-11-18' }), ev('a2', { dateTime: '2026-11-19T09:00:00Z', timeZone: 'UTC' })],
      b: [ev('b1', { dateTime: '2026-11-17T23:00:00Z', timeZone: 'UTC' }), ev('b2', { dateTime: '2026-11-18T08:00:00+00:00', timeZone: 'UTC' })],
    } as unknown as Record<string, Item[]>;
    const out = await runFanout(spec(listSource(lists), { key: 'start', dir: 'asc', compare: 'instant' }), {}, [vb('a'), vb('b')], null, 4, mk, base());
    expect(out.items.map((i) => i.id)).toEqual(['b1', 'a1', 'b2', 'a2']);
  });

  it('a source whose window is used up but has more blocks the merge (the page is short, never out of order)', async () => {
    // a's page from o:1 with skip 1 holds only one unseen item, but a has more: b's older item must wait.
    const lists = { a: [item('a1', 9), item('a2', 8), item('a3', 7), item('a4', 6)], b: [item('b1', 1)] };
    const out = await runFanout(spec(listSource(lists)), {}, [vb('a'), vb('b')],
      { a: { pos: 'o:1', skip: 1, done: false }, b: { pos: null, skip: 0, done: false } }, 2, mk, base());
    expect(out.items.map((i) => i.id)).toEqual(['a3']);
    expect(out.parts).toEqual({ a: { pos: 'o:3', skip: 0, done: false }, b: { pos: null, skip: 0, done: false } });
  });

  it('per-source inputs (Resolved.perTarget) reach their own source', async () => {
    const seen: Record<string, unknown> = {};
    const s = {
      targeting: 'fanout', merge: MAIL_MERGE, name: 't', category: 'calendar', op: 'read',
      page: async (input: unknown, call: ToolCall) => { seen[(call as TestCall).vb.account] = input; return { items: [], next: null }; },
    } as unknown as FanoutSpec<Record<string, unknown>, Item>;
    await runFanout(s, { all: true }, [vb('a'), vb('b')], null, 5, mk, base(), { inputFor: (v) => ({ only: v.account }) });
    expect(seen).toEqual({ a: { only: 'a' }, b: { only: 'b' } });
  });

  it('the sources\' skipped counts are summed', async () => {
    const out = await runFanout(spec(async () => ({ items: [], next: null, skipped: 3 })), {}, [vb('a'), vb('b')], null, 5, mk, base());
    expect(out.skipped).toBe(6);
  });
});

describe('concurrency and deadlines', () => {
  it('at most 4 sources in flight; all 8 run', async () => {
    let inFlight = 0;
    let peak = 0;
    const s = spec(async () => {
      inFlight++;
      peak = Math.max(peak, inFlight);
      await new Promise((r) => setTimeout(r, 5));
      inFlight--;
      return { items: [], next: null };
    });
    const targets = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'].map((a) => vb(a));
    const out = await runFanout(s, {}, targets, null, 5, mk, base());
    expect(peak).toBe(4);
    expect(out.sources).toHaveLength(8);
  });

  it('one target: the call\'s own deadline and signal (no reserve); several: min(call deadline − 5 s, admitted + 45 s), each with its own signal', async () => {
    const seen: { deadlineAt: number; signal: AbortSignal }[] = [];
    const s = spec(async (_a, _r, call) => { seen.push({ deadlineAt: call.sctx.deadlineAt, signal: call.sctx.signal }); return { items: [], next: null }; });
    const b1 = base(120_000);
    await runFanout(s, {}, [vb('a')], null, 5, mk, b1);
    expect(seen[0]!.deadlineAt).toBe(b1.deadlineAt);
    expect(seen[0]!.signal).toBe(b1.signal);
    seen.length = 0;
    const before = Date.now();
    const b2 = base(120_000);
    await runFanout(s, {}, [vb('a'), vb('b')], null, 5, mk, b2);
    for (const x of seen) {
      expect(x.deadlineAt).toBeGreaterThanOrEqual(before + 45_000);
      expect(x.deadlineAt).toBeLessThanOrEqual(Date.now() + 45_000);
    }
    expect(seen[0]!.signal).not.toBe(seen[1]!.signal);
    seen.length = 0;
    const b3 = base(30_000);   // a short call: the call deadline wins over admitted + 45 s
    await runFanout(s, {}, [vb('a'), vb('b')], null, 5, mk, b3);
    for (const x of seen) expect(x.deadlineAt).toBe(b3.deadlineAt - 5_000);
  });

  it('a source past its deadline is `timeout` (its signal aborted); the others still answer', async () => {
    let aborted = false;
    const s = spec(async (account, req, call) => {
      if (account === 'slow') {
        return new Promise<SourcePage<Item>>((_res, rej) => {
          call.sctx.signal.addEventListener('abort', () => { aborted = true; rej(new Error('aborted')); });
        });
      }
      return listSource({ fast: [item('f1', 1)] })(account, req, call);
    });
    const out = await runFanout(s, {}, [vb('slow'), vb('fast')], null, 5, mk, base(5_100));
    expect(aborted).toBe(true);
    expect(out.items.map((i) => i.id)).toEqual(['f1']);
    expect(out.sources[0]).toMatchObject({ account: 'slow', status: 'timeout', code: 'upstream_unavailable', reason: 'source_timeout', returned: 0, more: true });
    expect(out.parts.slow).toEqual({ pos: null, skip: 0, done: false, lastError: 'upstream_unavailable' });
  });

  it('one target at a short budget gives exactly what its entry gives when called directly (its own deadline error, or its items; never source_timeout)', async () => {
    // An entry that refuses when less than a second of its call's budget is left (as the services' deadline checks do).
    const late = new BridgeError('upstream_unavailable', { reason: 'deadline' });
    const entry = async (sctx: ServiceContext): Promise<SourcePage<Item>> => {
      if (sctx.deadlineAt - Date.now() < 1_000) throw late;
      return { items: [item('x1', 1)], next: null };
    };
    const s = spec(async (_a, _r, call) => entry(call.sctx));
    // 900 ms: the entry itself refuses; through the fan-out, the very same error.
    const short = base(900);
    expect(await caughtAsync(entry(short))).toBe(late);
    expect(await caughtAsync(runFanout(s, {}, [vb('a')], null, 5, mk, base(900)))).toBe(late);
    // 5,050 ms: the entry serves; through the fan-out too (a 5 s reserve would have left it 50 ms and a deadline error).
    expect((await entry(base(5_050))).items.map((i) => i.id)).toEqual(['x1']);
    const out = await runFanout(s, {}, [vb('a')], null, 5, mk, base(5_050));
    expect(out.items.map((i) => i.id)).toEqual(['x1']);
    expect(out.sources[0]).toMatchObject({ account: 'a', status: 'ok', returned: 1 });
  });
});

describe('failures', () => {
  it('one source failing never fails the others; its status carries code, reason and hint; its part keeps its position', async () => {
    const s = spec(async (account, req, call) => {
      if (account === 'bad') throw new BridgeError('upstream_auth_failed', { reason: 'token_revoked', hint: 'relink' });
      return listSource({ good: [item('g1', 1)] })(account, req, call);
    });
    const prior: Record<string, CursorPart> = { bad: { pos: 'o:7', skip: 2, done: false }, good: { pos: null, skip: 0, done: false } };
    const out = await runFanout(s, {}, [vb('bad'), vb('good')], prior, 5, mk, base());
    expect(out.items.map((i) => i.id)).toEqual(['g1']);
    expect(out.sources[0]).toEqual({ account: 'bad', label: 'Label bad', tags: ['personal'], status: 'error', code: 'upstream_auth_failed', reason: 'token_revoked', hint: 'relink', returned: 0, more: true });
    expect(out.parts.bad).toEqual({ pos: 'o:7', skip: 2, done: false, lastError: 'upstream_auth_failed' });
  });

  it('a non-typed failure is `internal` in its status', async () => {
    const s = spec(async (account) => { if (account === 'bad') throw new TypeError('x'); return { items: [], next: null }; });
    const out = await runFanout(s, {}, [vb('bad'), vb('ok')], null, 5, mk, base());
    expect(out.sources[0]).toMatchObject({ status: 'error', code: 'internal' });
    expect(out.sources[0]).not.toHaveProperty('reason');
  });

  it('all failed: one target → its own error object; several → the first failed in target order', async () => {
    const own = new BridgeError('circuit_open', { reason: 'x' });
    expect(await caughtAsync(runFanout(spec(async () => { throw own; }), {}, [vb('a')], null, 5, mk, base()))).toBe(own);
    const errs: Record<string, BridgeError> = { a: new BridgeError('upstream_unavailable'), b: new BridgeError('rate_limited') };
    const s = spec(async (account) => {
      if (account === 'a') await new Promise((r) => setTimeout(r, 10));   // a fails LAST, but is first in target order
      throw errs[account];
    });
    expect(await caughtAsync(runFanout(s, {}, [vb('a'), vb('b')], null, 5, mk, base()))).toBe(errs.a);
  });

  it('a missing or malformed cursor part is invalid_input{cursor}, before any source runs', async () => {
    let ran = 0;
    const s = spec(async () => { ran++; return { items: [], next: null }; });
    for (const parts of [{ a: { pos: null, skip: 0, done: false } }, { a: { pos: null, skip: -1, done: false }, b: { pos: null, skip: 0, done: false } }]) {
      const e = await caughtAsync(runFanout(s, {}, [vb('a'), vb('b')], parts as Record<string, CursorPart>, 5, mk, base()));
      expect((e as BridgeError).code).toBe('invalid_input');
      expect((e as BridgeError).detail).toEqual({ field: 'cursor' });
    }
    expect(ran).toBe(0);
  });
});

describe('structural budget and position cap', () => {
  it('a hostile oversized source is cut to what fits its share and `truncated`; the others are untouched', async () => {
    const huge = (id: string, minute: number): Item => ({ id, received: at(minute), blob: 'x'.repeat(20_000) } as unknown as Item);
    const lists = { hostile: Array.from({ length: 10 }, (_, i) => huge(`h${i}`, 100 - i)), fine: [item('f1', 1), item('f2', 0)] };
    const out = await runFanout(spec(listSource(lists)), {}, [vb('hostile'), vb('fine')], null, 20, mk, base());
    const share = Math.floor(FANOUT_ITEM_BUDGET / 2);
    const kept = out.items.filter((i) => i.id.startsWith('h'));
    expect(kept.length).toBe(Math.floor(share / JSON.stringify(lists.hostile[0]).length));
    expect(out.items.filter((i) => i.id.startsWith('f')).map((i) => i.id)).toEqual(['f1', 'f2']);
    expect(out.sources[0]).toMatchObject({ status: 'truncated', code: 'too_large', reason: 'source_budget', more: true, returned: kept.length });
    expect(out.sources[1]).toMatchObject({ status: 'ok', more: false });
    expect(out.parts.hostile).toEqual({ pos: null, skip: kept.length, done: false });
  });

  it('a single item over the whole share is dropped and counted, so paging still advances (several targets)', async () => {
    const lists = { a: [{ id: 'big', received: at(5), blob: 'y'.repeat(FANOUT_ITEM_BUDGET + 1) } as unknown as Item, item('a2', 4)], b: [] };
    const s = spec(listSource(lists));
    const p1 = await runFanout(s, {}, [vb('a'), vb('b')], null, 5, mk, base());
    expect(p1.items).toEqual([]);
    expect(p1.sources[0]).toMatchObject({ status: 'truncated', returned: 0, more: true });
    expect(p1.parts.a).toEqual({ pos: null, skip: 1, done: false });
    const p2 = await runFanout(s, {}, [vb('a'), vb('b')], p1.parts, 5, mk, base());
    expect(p2.items.map((i) => i.id)).toEqual(['a2']);
    expect(hasMore(p2.parts)).toBe(false);
  });

  it('one target has no structural budget: the same oversized page comes back whole, as today', async () => {
    const lists = { a: [{ id: 'big', received: at(5), blob: 'y'.repeat(FANOUT_ITEM_BUDGET + 1) } as unknown as Item, item('a2', 4)] };
    const out = await runFanout(spec(listSource(lists)), {}, [vb('a')], null, 5, mk, base());
    expect(out.items.map((i) => i.id)).toEqual(['big', 'a2']);
    expect(out.sources[0]).toMatchObject({ status: 'ok', returned: 2, more: false });
    expect(hasMore(out.parts)).toBe(false);
  });

  it('a next position longer than 4,096 characters ends the source `truncated` (more: true) and done', async () => {
    const s = spec(async () => ({ items: [item('a1', 1)], next: 'p'.repeat(MAX_POSITION_CHARS + 1) }));
    const out = await runFanout(s, {}, [vb('a')], null, 1, mk, base());
    expect(out.items.map((i) => i.id)).toEqual(['a1']);
    expect(out.sources[0]).toMatchObject({ status: 'truncated', code: 'too_large', reason: 'position_too_long', more: true, returned: 1 });
    expect(out.parts.a).toEqual({ pos: null, skip: 0, done: true, lastError: 'too_large' });
    const ok = await runFanout(spec(async () => ({ items: [item('a1', 1)], next: 'p'.repeat(MAX_POSITION_CHARS) })), {}, [vb('a')], null, 1, mk, base());
    expect(ok.parts.a).toEqual({ pos: 'p'.repeat(MAX_POSITION_CHARS), skip: 0, done: false });
  });

  it('a skip longer than the page (the caller lowered `limit`) moves on to the next page', async () => {
    const lists = { a: Array.from({ length: 10 }, (_, i) => item(`a${i}`, 100 - i)) };
    const out = await runFanout(spec(listSource(lists)), {}, [vb('a')], { a: { pos: null, skip: 4, done: false } }, 2, mk, base());
    expect(out.items.map((i) => i.id)).toEqual(['a4', 'a5']);
  });
});

/** mulberry32 (a failure reproduces from the printed seed). */
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe('property: paging under random failures returns every item exactly once, in merge order (SEC-87)', () => {
  it('200 seeded worlds of 1-8 sources', async () => {
    const SEED = 0xfa70a7;
    const r = rng(SEED);
    for (let w = 0; w < 200; w++) {
      const n = 1 + Math.floor(r() * 8);
      const accounts = Array.from({ length: n }, (_, i) => `acct${i}`);
      const lists: Record<string, Item[]> = {};
      for (const a of accounts) {
        const len = Math.floor(r() * 25);
        const minutes = Array.from({ length: len }, () => Math.floor(r() * 40)).sort((x, y) => y - x);
        lists[a] = minutes.map((m, i) => item(`${a}-${String(i).padStart(2, '0')}`, m));
      }
      const failRate = r() < 0.5 ? 0 : 0.3;
      const page = listSource(lists);
      const s = spec(async (account, req, call) => {
        if (r() < failRate) throw new BridgeError('upstream_unavailable');
        return page(account, req, call);
      });
      const targets = accounts.map((a) => vb(a));
      const seen: Item[] = [];
      let parts: Record<string, CursorPart> | null = null;
      for (let guard = 0; guard < 500; guard++) {
        const limit = 1 + Math.floor(r() * 6);
        let out;
        try {
          out = await runFanout(s, {}, targets, parts, limit, mk, base());
        } catch {
          continue;   // every source failed this time: the caller retries with the same cursor
        }
        seen.push(...out.items);
        parts = out.parts;
        if (!hasMore(parts)) break;
      }
      const ids = seen.map((i) => `${i.account}:${i.id}`);
      const expected = accounts.flatMap((a) => lists[a]!.map((i) => `${a}:${i.id}`));
      expect(new Set(ids).size, `seed ${SEED} world ${w}`).toBe(ids.length);
      expect([...ids].sort(), `seed ${SEED} world ${w}`).toEqual([...expected].sort());
      if (failRate === 0) {
        // Without failures the pages concatenate to the global merge order (received desc, then account, then id).
        const order = [...seen].sort((x, y) => (Date.parse(y.received) - Date.parse(x.received))
          || (x.account! < y.account! ? -1 : x.account! > y.account! ? 1 : 0) || (x.id < y.id ? -1 : x.id > y.id ? 1 : 0));
        expect(seen.map((i) => i.id), `seed ${SEED} world ${w}`).toEqual(order.map((i) => i.id));
      }
    }
  });
});
