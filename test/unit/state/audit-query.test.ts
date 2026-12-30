// auditQuery (S3, decision 109): the Activity page's paged, server-side filtered read of the audit trail. Every behavioural
// assertion runs against BOTH the real Durable Object and FakeState (any divergence fails one of the two variants).
// What is pinned: the argument grammar (every violation is an invalid argument), exact matching on the tool column (the whole
// column, the part before the first `/`, the part after it; never LIKE), icloud <-> NULL account, the three outcome forms, the
// 5,000-row examination bound and `scannedTo`, paging to the end with no gap and no repeat, and retention.
import { runInDurableObject } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { ERROR_MESSAGES } from '../../../src/core/errors';
import type { AccountArg, AuditEntry } from '../../../src/core/state';
import type { FakeState } from '../../fakes/fake-state';
import { DAY, describeBoth, expectInvalid, makeFake, makeReal, type Subject } from './helpers';

type Filter = { tool: string | null; account: string | null; outcome: string | null };
const ALL: Filter = { tool: null, account: null, outcome: null };
const f = (over: Partial<Filter>): Filter => ({ ...ALL, ...over });

type In = Omit<AuditEntry, 'at' | 'account'> & AccountArg;
const rec = (over: Partial<In> = {}): In => ({ cid: 'cid-1', tool: 'mail_send', outcome: 'ok', targets: [], decision: null, ...over });

/** One white-box seeded row: the n-th row of a seed gets sequence number (first seq of the table) + n. */
interface SeedRow { tool: string; account: string | null; outcome: string }

/** White-box bulk seeding on either variant (a fresh table: the rows get seq 1 … n in order). 12,000 recordAudit calls would be slow. */
async function seed(s: Subject, n: number, at: number, pick: (i: number) => SeedRow): Promise<void> {
  if (s.stub === null) {
    const fake = s.state as FakeState;
    for (let i = 0; i < n; i++) {
      const r = pick(i);
      fake.audit.push({ at, cid: `seed-${i}`, tool: r.tool, outcome: r.outcome as 'ok', targets: [], decision: null, ...(r.account !== null ? { account: r.account } : {}) });
    }
    return;
  }
  await runInDurableObject(s.stub, (_instance, st) => {
    st.storage.transactionSync(() => {
      for (let i = 0; i < n; i++) {
        const r = pick(i);
        st.storage.sql.exec(`INSERT INTO audit (at, cid, tool, outcome, targets, decision, account) VALUES (?, ?, ?, ?, '[]', NULL, ?)`,
          at, `seed-${i}`, r.tool, r.outcome, r.account);
      }
    });
  });
}

const tools = (rows: readonly { tool: string }[]): string[] => rows.map((r) => r.tool);
const seqs = (rows: readonly { seq: number }[]): number[] => rows.map((r) => r.seq);

describeBoth('auditQuery: shape, order and the tool column (exact matching, never LIKE)', (make) => {
  it('returns each row with its seq, newest first, in the listAudit shape (no account key for icloud rows)', async () => {
    const { state, clock } = await make();
    const t0 = clock.now();
    await state.recordAudit(rec({ cid: 'a', tool: 'mail_get', targets: ['m1.x.1.2'], decision: 'read' }));
    clock.advance(1000);
    await state.recordAudit({ ...rec({ cid: 'b', tool: 'mail_send', outcome: 'gate_refused', decision: 'refused:x' }), account: 'm365' });
    const r = await state.auditQuery(ALL, null, 10);
    expect(r).toEqual({
      rows: [
        { seq: 2, at: t0 + 1000, cid: 'b', tool: 'mail_send', outcome: 'gate_refused', targets: [], decision: 'refused:x', account: 'm365' },
        { seq: 1, at: t0, cid: 'a', tool: 'mail_get', outcome: 'ok', targets: ['m1.x.1.2'], decision: 'read' },
      ],
      scannedTo: null, scannedToAt: null,
    });
    expect(Object.keys(r.rows[1]!)).toEqual(['seq', 'at', 'cid', 'tool', 'outcome', 'targets', 'decision']);
    // the rows are the ones listAudit returns, plus their seq
    expect(r.rows.map(({ seq: _seq, ...e }) => e)).toEqual(await state.listAudit(10));
  });

  it('an empty trail gives no rows and scannedTo null', async () => {
    const { state } = await make();
    expect(await state.auditQuery(ALL, null, 100)).toEqual({ rows: [], scannedTo: null, scannedToAt: null });
    expect(await state.auditQuery(f({ tool: 'mail_send' }), 5, 1)).toEqual({ rows: [], scannedTo: null, scannedToAt: null });
  });

  it('tool matches the whole column, the part before the first "/", or the part after it, and nothing else', async () => {
    const { state } = await make();
    const columns = [
      'mail_send',                      // 1  whole column = base            -> match
      'mail_send/send_to_accountant',   // 2  base/called, base equal         -> match
      'mail_send_x',                    // 3  longer name with the prefix     -> trap
      'x/mail_send',                    // 4  called equal (after the slash)  -> match
      '/mail_send',                     // 5  empty before, after equal       -> match
      'mail_send/',                     // 6  before equal, empty after       -> match
      'mail_get/mail_send',             // 7  a preset of another base named mail_send -> match (after)
      'mail_send/mail_send',            // 8  both parts equal                -> match
      'MAIL_SEND',                      // 9  case differs                    -> trap
      'mail_sendx/y',                   // 10 prefix on the before part       -> trap
      'x/mail_sendx',                   // 11 prefix on the after part        -> trap
      'xmail_send/y',                   // 12 suffix on the before part       -> trap
      'mailXsend',                      // 13 LIKE's `_` wildcard             -> trap
      'mail_send_x/mail_send_y',        // 14                                 -> trap
      'a/b/mail_send',                  // 15 after the FIRST slash is `b/mail_send` -> trap
      'mail_send/a/b',                  // 16 before the first slash is equal -> match
      'a/mail_send/b',                  // 17 after the first slash is `mail_send/b` -> trap
      'mail_get',                       // 18                                 -> trap
      'mail_send/MAIL_SEND',            // 19 before equal                    -> match
      'send_to_accountant',             // 20 a called name alone             -> trap
    ];
    for (const [i, tool] of columns.entries()) await state.recordAudit(rec({ cid: `c${i + 1}`, tool }));
    const match = async (tool: string): Promise<number[]> => seqs((await state.auditQuery(f({ tool }), null, 100)).rows);
    expect(await match('mail_send')).toEqual([19, 16, 8, 7, 6, 5, 4, 2, 1]);
    expect(tools((await state.auditQuery(f({ tool: 'mail_send' }), null, 100)).rows)).toEqual(
      ['mail_send/MAIL_SEND', 'mail_send/a/b', 'mail_send/mail_send', 'mail_get/mail_send', 'mail_send/', '/mail_send', 'x/mail_send',
        'mail_send/send_to_accountant', 'mail_send']);
    // the called name matches only a row that carries it after the slash (or is exactly it)
    expect(await match('send_to_accountant')).toEqual([20, 2]);
    expect(await match('mail_send_x')).toEqual([14, 3]);        // the whole column (3) and the before part of row 14
    expect(await match('mail_s')).toEqual([]);                  // no prefix match
    expect(await match('mail')).toEqual([]);
    expect(await match('mail_sen')).toEqual([]);
    expect(await match('b')).toEqual([]);                       // `b` is only a later segment of rows 15 and 16, never a part before or after the first slash
    expect(await match('a')).toEqual([17, 15]);                 // the before part of rows 15 and 17; row 16's after part is `a/b`
    expect(await match('mail_get')).toEqual([18, 7]);           // whole column (18) and before-slash (7)
    expect(await match('x')).toEqual([11, 4]);                  // the before part of rows 11 and 4
  });

  it('matches by the before part too (a base name finds its presets), and never by the `_` or `%` wildcard', async () => {
    const { state } = await make();
    for (const [i, tool] of ['mail_send/p1', 'mail_search/p2', 'mailXsend/p3', 'mail%send/p4'].entries()) await state.recordAudit(rec({ cid: `c${i}`, tool }));
    expect(tools((await state.auditQuery(f({ tool: 'mail_send' }), null, 100)).rows)).toEqual(['mail_send/p1']);
    expect(tools((await state.auditQuery(f({ tool: 'p1' }), null, 100)).rows)).toEqual(['mail_send/p1']);
    expect(tools((await state.auditQuery(f({ tool: 'p3' }), null, 100)).rows)).toEqual(['mailXsend/p3']);
    expect(tools((await state.auditQuery(f({ tool: 'p4' }), null, 100)).rows)).toEqual(['mail%send/p4']);
  });
});

describeBoth('auditQuery: account (icloud <-> NULL) and outcome', (make) => {
  it('account icloud matches the rows with no account (absent, null or icloud when recorded); another id matches exactly', async () => {
    const { state } = await make();
    await state.recordAudit(rec({ cid: 'a' }));
    await state.recordAudit({ ...rec({ cid: 'b' }), account: null });
    await state.recordAudit({ ...rec({ cid: 'c' }), account: 'icloud' });
    await state.recordAudit({ ...rec({ cid: 'd' }), account: 'm365' });
    await state.recordAudit({ ...rec({ cid: 'e' }), account: 'gmail-2' });
    await state.recordAudit({ ...rec({ cid: 'f' }), account: 'm365-b' });
    const ic = await state.auditQuery(f({ account: 'icloud' }), null, 100);
    expect(ic.rows.map((r) => r.cid)).toEqual(['c', 'b', 'a']);
    for (const r of ic.rows) expect('account' in r).toBe(false);
    expect((await state.auditQuery(f({ account: 'm365' }), null, 100)).rows.map((r) => [r.cid, r.account])).toEqual([['d', 'm365']]);
    expect((await state.auditQuery(f({ account: 'gmail-2' }), null, 100)).rows.map((r) => r.cid)).toEqual(['e']);
    expect((await state.auditQuery(f({ account: 'nobody' }), null, 100)).rows).toEqual([]);
    expect((await state.auditQuery(ALL, null, 100)).rows.map((r) => r.cid)).toEqual(['f', 'e', 'd', 'c', 'b', 'a']);
  });

  it('outcome: ok, failed (anything but ok) or one closed error code, matched exactly', async () => {
    const { state } = await make();
    const outcomes = ['ok', 'gate_refused', 'ok', 'daily_cap_reached', 'internal', 'gate_refused', 'in_progress', 'ok'] as const;
    for (const [i, outcome] of outcomes.entries()) await state.recordAudit(rec({ cid: `c${i + 1}`, outcome }));
    const cids = async (outcome: string): Promise<string[]> => (await state.auditQuery(f({ outcome }), null, 100)).rows.map((r) => r.cid);
    expect(await cids('ok')).toEqual(['c8', 'c3', 'c1']);
    expect(await cids('failed')).toEqual(['c7', 'c6', 'c5', 'c4', 'c2']);
    expect(await cids('gate_refused')).toEqual(['c6', 'c2']);
    expect(await cids('daily_cap_reached')).toEqual(['c4']);
    expect(await cids('busy')).toEqual([]);
  });

  it('the three filters combine with AND', async () => {
    const { state } = await make();
    await state.recordAudit({ ...rec({ cid: 'a', tool: 'mail_send', outcome: 'ok' }), account: 'm365' });
    await state.recordAudit({ ...rec({ cid: 'b', tool: 'mail_send/to_boss', outcome: 'gate_refused' }), account: 'm365' });
    await state.recordAudit({ ...rec({ cid: 'c', tool: 'mail_send/to_boss', outcome: 'gate_refused' }) });
    await state.recordAudit({ ...rec({ cid: 'd', tool: 'mail_get', outcome: 'gate_refused' }), account: 'm365' });
    await state.recordAudit({ ...rec({ cid: 'e', tool: 'to_boss', outcome: 'ok' }), account: 'm365' });
    const cids = async (flt: Filter): Promise<string[]> => (await state.auditQuery(flt, null, 100)).rows.map((r) => r.cid);
    expect(await cids({ tool: 'mail_send', account: 'm365', outcome: 'failed' })).toEqual(['b']);
    expect(await cids({ tool: 'mail_send', account: 'icloud', outcome: 'failed' })).toEqual(['c']);
    expect(await cids({ tool: 'to_boss', account: null, outcome: null })).toEqual(['e', 'c', 'b']);
    expect(await cids({ tool: 'to_boss', account: 'm365', outcome: 'ok' })).toEqual(['e']);
    expect(await cids({ tool: null, account: 'm365', outcome: 'gate_refused' })).toEqual(['d', 'b']);
    expect(await cids({ tool: 'mail_get', account: 'm365', outcome: 'ok' })).toEqual([]);
  });
});

describeBoth('auditQuery: the 5,000-row examination bound, scannedTo and paging', (make) => {
  it('one call examines at most 5,000 rows: a match older than the window needs the next call, and scannedTo is the lowest row examined', async () => {
    const s = await make();
    // 12,000 rows (seq 1..12000), all mail_update, except seq 3 (contacts_delete, the only match)
    await seed(s, 12_000, s.clock.now(), (i) => ({ tool: i === 2 ? 'contacts_delete' : 'mail_update', account: null, outcome: 'ok' }));
    const flt = f({ tool: 'contacts_delete' });
    const at = s.clock.now();
    const p1 = await s.state.auditQuery(flt, null, 100);
    // seq 12000 … 7001 examined; scannedToAt is the time of row 7001, which is not a match
    expect(p1).toEqual({ rows: [], scannedTo: 7001, scannedToAt: at });
    const p2 = await s.state.auditQuery(flt, p1.scannedTo, 100);
    expect(p2).toEqual({ rows: [], scannedTo: 2001, scannedToAt: at });   // 7000 … 2001
    const p3 = await s.state.auditQuery(flt, p2.scannedTo, 100);
    expect(seqs(p3.rows)).toEqual([3]);                          // 2000 … 1 (only 2,000 rows): the first row was reached
    expect(p3.scannedTo).toBeNull();
  }, 60_000);

  it('the bound is exact: 5,000 rows are examined, the 5,001st is not', async () => {
    const s = await make();
    // 5,001 rows (seq 1..5001); the match is the oldest row, seq 1
    await seed(s, 5001, s.clock.now(), (i) => ({ tool: i === 0 ? 'mail_send' : 'mail_get', account: null, outcome: 'ok' }));
    const flt = f({ tool: 'mail_send' });
    // seq 5001 … 2 are examined (5,000 rows), the match at seq 1 is not
    expect(await s.state.auditQuery(flt, null, 100)).toEqual({ rows: [], scannedTo: 2, scannedToAt: s.clock.now() });
    const next = await s.state.auditQuery(flt, 2, 100);
    expect(seqs(next.rows)).toEqual([1]);
    expect(next.scannedTo).toBeNull();
    // below seq 5001 the window is exactly seq 5000 … 1: the match is inside it and the first row was reached
    const w = await s.state.auditQuery(flt, 5001, 100);
    expect(seqs(w.rows)).toEqual([1]);
    expect(w.scannedTo).toBeNull();
  }, 60_000);

  it('a page that fills up stops at its last match: scannedTo is that row, and the next page starts below it', async () => {
    const { state } = await make();
    for (let i = 1; i <= 5; i++) await state.recordAudit(rec({ cid: `c${i}` }));
    const a = await state.auditQuery(ALL, null, 2);
    expect(seqs(a.rows)).toEqual([5, 4]);
    expect(a.scannedTo).toBe(4);
    const b = await state.auditQuery(ALL, a.scannedTo, 2);
    expect(seqs(b.rows)).toEqual([3, 2]);
    expect(b.scannedTo).toBe(2);
    const c = await state.auditQuery(ALL, b.scannedTo, 2);
    expect(seqs(c.rows)).toEqual([1]);
    expect(c.scannedTo).toBeNull();
    // the page that fills up exactly on the oldest row has nothing left below it
    const d = await state.auditQuery(ALL, 3, 2);
    expect(seqs(d.rows)).toEqual([2, 1]);
    expect(d.scannedTo).toBeNull();
  });

  it('beforeSeq is exclusive: null starts at the newest row, a seq excludes that row, 1 leaves nothing', async () => {
    const { state } = await make();
    for (let i = 1; i <= 3; i++) await state.recordAudit(rec({ cid: `c${i}` }));
    expect(seqs((await state.auditQuery(ALL, null, 100)).rows)).toEqual([3, 2, 1]);
    expect(seqs((await state.auditQuery(ALL, 3, 100)).rows)).toEqual([2, 1]);
    expect(seqs((await state.auditQuery(ALL, 2, 100)).rows)).toEqual([1]);
    expect(await state.auditQuery(ALL, 1, 100)).toEqual({ rows: [], scannedTo: null, scannedToAt: null });
    expect(seqs((await state.auditQuery(ALL, 1_000_000, 100)).rows)).toEqual([3, 2, 1]);
    expect(await state.auditQuery(ALL, Number.MAX_SAFE_INTEGER, 1)).toMatchObject({ scannedTo: 3 });
  });

  it('scannedToAt is the time of the row scannedTo names, and null with scannedTo (S3 supervisor decision)', async () => {
    const { state, clock } = await make();
    const t0 = clock.now();
    for (let i = 1; i <= 6; i++) {
      await state.recordAudit(rec({ cid: `c${i}`, tool: i % 2 === 0 ? 'mail_send' : 'mail_get' }));
      clock.advance(1000);
    }
    // a full page stops at its last match: seq 4, recorded at t0 + 3000
    expect(await state.auditQuery(f({ tool: 'mail_send' }), null, 2)).toMatchObject({ scannedTo: 4, scannedToAt: t0 + 3000 });
    expect(await state.auditQuery(f({ tool: 'mail_send' }), null, 1)).toMatchObject({ scannedTo: 6, scannedToAt: t0 + 5000 });
    // a page with room left reaches the oldest row: both null
    expect(await state.auditQuery(f({ tool: 'mail_send' }), 5, 100)).toMatchObject({ scannedTo: null, scannedToAt: null });
  });

  it('limit caps the matches: 100 at most per call, whatever the window holds', async () => {
    const s = await make();
    await seed(s, 400, s.clock.now(), () => ({ tool: 'mail_update', account: null, outcome: 'ok' }));
    const r = await s.state.auditQuery(ALL, null, 100);
    expect(r.rows).toHaveLength(100);
    expect(seqs(r.rows)).toEqual(Array.from({ length: 100 }, (_, i) => 400 - i));
    expect(r.scannedTo).toBe(301);
    expect((await s.state.auditQuery(ALL, null, 1)).rows).toHaveLength(1);
  }, 60_000);

  it('paging with scannedTo walks the whole trail to the end: no gap, no repeat, every call bounded', async () => {
    const s = await make();
    const N = 7000;
    // row i (seq i+1) is a match for tool mail_send when i % 7 === 0: half as a whole column, half as `mail_send/<preset>`
    const isMatch = (i: number): boolean => i % 7 === 0;
    await seed(s, N, s.clock.now(), (i) => ({
      tool: isMatch(i) ? (i % 14 === 0 ? 'mail_send' : 'mail_send/preset_a') : (i % 3 === 0 ? 'mail_get' : 'contacts_search/mail_sender'),
      account: i % 5 === 0 ? 'm365' : null, outcome: 'ok',
    }));
    const expected = Array.from({ length: N }, (_, i) => i).filter(isMatch).map((i) => i + 1).reverse();   // newest first
    const got: number[] = [];
    let before: number | null = null;
    let calls = 0;
    let prevScanned = Number.POSITIVE_INFINITY;
    for (;;) {
      const r: { rows: { seq: number }[]; scannedTo: number | null; scannedToAt: number | null } = await s.state.auditQuery(f({ tool: 'mail_send' }), before, 100);
      calls++;
      expect(r.rows.length).toBeLessThanOrEqual(100);
      got.push(...seqs(r.rows));
      if (r.scannedTo === null) break;
      expect(r.scannedTo).toBeLessThan(prevScanned);          // strictly decreasing: the walk always advances
      expect(r.scannedTo).toBeGreaterThanOrEqual(1);
      prevScanned = r.scannedTo;
      before = r.scannedTo;
      expect(calls).toBeLessThan(40);
    }
    expect(got).toEqual(expected);
    expect(new Set(got).size).toBe(got.length);
    expect(calls).toBeGreaterThanOrEqual(Math.ceil(expected.length / 100));
    // the same walk with a filter that matches nothing takes ceil(7000 / 5000) = 2 calls and returns nothing
    const none = await s.state.auditQuery(f({ tool: 'no_such_tool' }), null, 100);
    expect(none).toEqual({ rows: [], scannedTo: N - 5000 + 1, scannedToAt: s.clock.now() });
    expect(await s.state.auditQuery(f({ tool: 'no_such_tool' }), none.scannedTo, 100)).toEqual({ rows: [], scannedTo: null, scannedToAt: null });
  }, 60_000);

  // The lowest row examined comes out of the same single read of the window as the matches (no second read of the window).
  // These cases pin its edges: the lowest row of the window is itself a match, is not a match, or nothing matches at all.
  it('the lowest row of a not-full window is found whether or not it matches, and is never counted as an extra match', async () => {
    const s = await make();
    // 5,100 rows (seq 1..5100): mail_get except seq 101 (mail_send, the lowest row of the window below 5101) and seq 5100 (mail_send)
    await seed(s, 5100, s.clock.now(), (i) => ({ tool: i === 100 || i === 5099 ? 'mail_send' : 'mail_get', account: null, outcome: 'ok' }));
    const flt = f({ tool: 'mail_send' });
    // window = seq 5100 … 101: the match at 101 is the lowest row of the window and a match; more rows lie below it
    const a = await s.state.auditQuery(flt, null, 100);
    expect(seqs(a.rows)).toEqual([5100, 101]);
    expect(a.scannedTo).toBe(101);
    expect(a.scannedToAt).toBe(s.clock.now());
    // a page of exactly one: it stops at the newest match, and the lowest row examined is that match
    const one = await s.state.auditQuery(flt, null, 1);
    expect(seqs(one.rows)).toEqual([5100]);
    expect(one.scannedTo).toBe(5100);
    // a page of two that fills on the lowest row of the window: the same answer as the not-full page
    const two = await s.state.auditQuery(flt, null, 2);
    expect(seqs(two.rows)).toEqual([5100, 101]);
    expect(two.scannedTo).toBe(101);
    // a window whose lowest row (seq 1) is not a match: the page holds only the match above it, and the window reaches the first row
    const b = await s.state.auditQuery(flt, 5000, 100);
    expect(seqs(b.rows)).toEqual([101]);
    expect(b.scannedTo).toBeNull();                      // seq 4999 … 1 holds fewer than 5,000 rows: the first row was reached
    const c = await s.state.auditQuery(flt, 5101, 3);
    expect(seqs(c.rows)).toEqual([5100, 101]);
    expect(c.scannedTo).toBe(101);
    // nothing matches: the window's lowest row is reported, and a trail smaller than the window reports null
    expect(await s.state.auditQuery(f({ tool: 'no_such_tool' }), 5101, 5)).toEqual({ rows: [], scannedTo: 101, scannedToAt: s.clock.now() });
    expect(await s.state.auditQuery(f({ tool: 'no_such_tool' }), 101, 5)).toEqual({ rows: [], scannedTo: null, scannedToAt: null });
  }, 60_000);
});

describeBoth('auditQuery: retention (kept 30 days, pruned first, as listAudit)', (make) => {
  it('a row past retention is neither returned nor counted, and the seq of the rest is unchanged', async () => {
    const { state, clock } = await make();
    await state.recordAudit(rec({ cid: 'old' }));
    clock.advance(10 * DAY);
    await state.recordAudit(rec({ cid: 'new' }));
    clock.advance(20 * DAY - 1);
    const both = await state.auditQuery(ALL, null, 100);
    expect(both.rows.map((r) => [r.seq, r.cid])).toEqual([[2, 'new'], [1, 'old']]);
    expect(both.scannedTo).toBeNull();
    clock.advance(1);                                      // `old` is now exactly 30 days old: pruned
    const one = await state.auditQuery(ALL, null, 100);
    expect(one.rows.map((r) => [r.seq, r.cid])).toEqual([[2, 'new']]);
    expect(one.scannedTo).toBeNull();
    expect((await state.listAudit(500)).map((e) => e.cid)).toEqual(['new']);
    // paging below the surviving row finds nothing, with nothing left
    expect(await state.auditQuery(ALL, 2, 100)).toEqual({ rows: [], scannedTo: null, scannedToAt: null });
    clock.advance(30 * DAY);                               // everything expired
    expect(await state.auditQuery(ALL, null, 100)).toEqual({ rows: [], scannedTo: null, scannedToAt: null });
  });

  it('retention applies to a seeded trail too (rows older than 30 days are gone before the window is read)', async () => {
    const s = await make();
    const now = s.clock.now();
    await seed(s, 300, now - 31 * DAY, () => ({ tool: 'mail_update', account: null, outcome: 'ok' }));
    await seed(s, 5, now, (i) => ({ tool: `fresh_${i}`, account: null, outcome: 'ok' }));
    const r = await s.state.auditQuery(ALL, null, 100);
    expect(tools(r.rows)).toEqual(['fresh_4', 'fresh_3', 'fresh_2', 'fresh_1', 'fresh_0']);
    expect(r.scannedTo).toBeNull();
  }, 60_000);
});

describeBoth('auditQuery: argument validation (a plain "invalid argument" Error, nothing read or written)', (make) => {
  // The defaults apply only to an ABSENT argument (a default parameter would also replace an explicit `undefined`, which
  // the refusal lists pass on purpose).
  const call = (s: Subject, filter: unknown, ...rest: unknown[]) =>
    s.state.auditQuery(filter as Filter, (rest.length > 0 ? rest[0] : null) as number | null, (rest.length > 1 ? rest[1] : 25) as number);

  it('refuses a filter that is not exactly { tool, account, outcome }', async () => {
    const s = await make();
    for (const bad of [null, undefined, [], [ALL], 'tool', 5, true, {}, { tool: null }, { tool: null, account: null },
      { tool: null, account: null, outcome: null, extra: null }, { tool: null, account: null, outcome: undefined },
      { tool: undefined, account: null, outcome: null }, { tool: 5, account: null, outcome: null }, { tool: null, account: {}, outcome: null },
      { tool: null, account: null, outcome: false }, { tool: ['mail_send'], account: null, outcome: null }]) {
      await expectInvalid(call(s, bad));
    }
  });

  it('refuses a tool that is not [a-z][a-z0-9_]{0,40}', async () => {
    const s = await make();
    for (const tool of ['', 'Mail', 'MAIL_SEND', '1a', '_a', 'a-b', 'a/b', 'a b', 'mail_send ', ' mail_send', 'mail_send\n', 'mail%', 'mail.send',
      `a${'b'.repeat(41)}`, 'ä', '\u0000']) {
      await expectInvalid(call(s, f({ tool })));
    }
    for (const tool of ['a', 'mail_send', 'send_to_accountant', `a${'b'.repeat(40)}`, 'a1_2']) {
      await expect(call(s, f({ tool }))).resolves.toEqual({ rows: [], scannedTo: null, scannedToAt: null });
    }
  });

  it('refuses an account that is not an account id (icloud is one)', async () => {
    const s = await make();
    for (const account of ['', 'M365', 'x', 'a_b', '1abc', 'icloud ', 'a b', 'a/b', `a${'b'.repeat(31)}`, '-ab']) await expectInvalid(call(s, f({ account })));
    for (const account of ['icloud', 'm365', 'gmail-2', `a${'b'.repeat(30)}`]) {
      await expect(call(s, f({ account }))).resolves.toEqual({ rows: [], scannedTo: null, scannedToAt: null });
    }
  });

  it('refuses an outcome that is not ok, failed or a closed error code', async () => {
    const s = await make();
    for (const outcome of ['', 'OK', 'Ok', 'failed ', 'FAILED', 'fail', 'success', 'exploded', 'toString', 'constructor', '__proto__', 'hasOwnProperty',
      'gate_refused ', 'Gate_Refused']) {
      await expectInvalid(call(s, f({ outcome })));
    }
    for (const outcome of ['ok', 'failed', ...Object.keys(ERROR_MESSAGES)]) {
      await expect(call(s, f({ outcome }))).resolves.toEqual({ rows: [], scannedTo: null, scannedToAt: null });
    }
  });

  it('refuses a beforeSeq that is not null or an integer >= 1', async () => {
    const s = await make();
    for (const before of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1, '5', true, {}, [], undefined]) {
      await expectInvalid(call(s, ALL, before));
    }
    for (const before of [null, 1, 2, Number.MAX_SAFE_INTEGER]) await expect(call(s, ALL, before)).resolves.toEqual({ rows: [], scannedTo: null, scannedToAt: null });
  });

  it('refuses a limit that is not an integer 1..100', async () => {
    const s = await make();
    for (const limit of [0, 101, 500, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, '5', true, null, undefined, {}]) {
      await expectInvalid(call(s, ALL, null, limit));
    }
    for (const limit of [1, 50, 100]) await expect(call(s, ALL, null, limit)).resolves.toEqual({ rows: [], scannedTo: null, scannedToAt: null });
  });

  it('a refused call changes nothing', async () => {
    const s = await make();
    await s.state.recordAudit(rec({ cid: 'a' }));
    await expectInvalid(call(s, f({ tool: 'Bad' })));
    await expectInvalid(call(s, ALL, 0));
    await expectInvalid(call(s, ALL, null, 101));
    expect((await s.state.listAudit(10)).map((e) => e.cid)).toEqual(['a']);
    expect(seqs((await s.state.auditQuery(ALL, null, 10)).rows)).toEqual([1]);
  });
});

describe('auditQuery: the real object and the fake answer alike', () => {
  it('the same seeded trail gives the same answer to every filter, page start and page size', async () => {
    const real = await makeReal();
    const fake = makeFake();
    const pick = (i: number): SeedRow => ({
      tool: ['mail_send', 'mail_send/send_to_boss', 'mail_get', 'x/mail_send', 'contacts_search', 'mail_send_x', 'mail_update/send_to_boss'][i % 7]!,
      account: [null, 'm365', null, 'gmail-2'][i % 4] ?? null,
      outcome: ['ok', 'ok', 'gate_refused', 'ok', 'internal', 'daily_cap_reached'][i % 6]!,
    });
    for (const s of [real, fake]) await seed(s, 6000, s.clock.now(), pick);
    let compared = 0;
    for (const tool of [null, 'mail_send', 'send_to_boss', 'mail_get', 'nothing']) {
      for (const account of [null, 'icloud', 'm365']) {
        for (const outcome of [null, 'ok', 'failed', 'gate_refused']) {
          for (const before of [null, 2500]) {
            const flt = { tool, account, outcome };
            const a = await real.state.auditQuery(flt, before, 37);
            const b = await fake.state.auditQuery(flt, before, 37);
            expect(a, JSON.stringify([flt, before])).toEqual(b);
            compared++;
          }
        }
      }
    }
    expect(compared).toBe(5 * 3 * 4 * 2);
  }, 120_000);
});
