// Paging cursors (schema v4 `cursors`, deploy D6a): cursorPut stores a state bound to (grant, tool, qhash) and returns a random
// 22-char handle; cursorTake returns it, or null for absent / expired / bound to something else, without consuming it.
// Nothing under src/ calls either method in this deploy (their first callers ship in D6b). The behaviour runs on BOTH the real
// Durable Object and FakeState; the alarm sweep and the raw rows on the real one.
import { describe, expect, it } from 'vitest';
import type { FakeState } from '../../fakes/fake-state';
import { count, describeBoth, expectInvalid, HOUR, makeReal, MIN, runAlarm, sql, type Subject } from './helpers';

const HANDLE = /^[A-Za-z0-9_-]{22}$/;
const MAX_STATE = 65_536;
const MAX_ROWS = 5_000;

/** Rows stored, on either variant. */
async function rowCount(s: Subject): Promise<number> {
  return s.stub === null ? (s.state as FakeState).cursors.size : count(s, 'cursors');
}

/**
 * White-box bulk seeding of `n` rows (handles 'seed-0' … 'seed-<n-1>', bound to 'g' / 't' / 'q', state 'seed-state'); row i
 * expires at `firstExpiry + i`, so a lower i is older. Either variant.
 */
async function seed(s: Subject, n: number, firstExpiry: number): Promise<void> {
  if (s.stub === null) {
    const fake = s.state as FakeState;
    for (let i = 0; i < n; i++) fake.cursors.set(`seed-${i}`, { grant: 'g', tool: 't', qhash: 'q', state: 'seed-state', expiresAt: firstExpiry + i });
    return;
  }
  await sql(s, `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM c WHERE i + 1 < ?)
    INSERT INTO cursors (handle, grant_id, tool, qhash, state, expires_at) SELECT 'seed-' || i, 'g', 't', 'q', 'seed-state', ? + i FROM c`, n, firstExpiry);
}

const takeSeed = (s: Subject, i: number): Promise<string | null> => s.state.cursorTake(`seed-${i}`, 'g', 't', 'q');

describeBoth('paging cursors', (make) => {
  it('puts and takes: a 22-character url-safe handle, a fresh one each time', async () => {
    const { state } = await make();
    const a = await state.cursorPut('grant-1', 'mail_search', 'hash-1', '{"offset":50}');
    const b = await state.cursorPut('grant-1', 'mail_search', 'hash-1', '{"offset":50}');
    expect(a).toMatch(HANDLE);
    expect(b).toMatch(HANDLE);
    expect(a).not.toBe(b);
    expect(await state.cursorTake(a, 'grant-1', 'mail_search', 'hash-1')).toBe('{"offset":50}');
    expect(await state.cursorTake(b, 'grant-1', 'mail_search', 'hash-1')).toBe('{"offset":50}');
  });

  it('keeps each state under its own handle', async () => {
    const { state } = await make();
    const a = await state.cursorPut('g', 't', 'q', 'state-a');
    const b = await state.cursorPut('g', 't', 'q', 'state-b');
    expect(await state.cursorTake(a, 'g', 't', 'q')).toBe('state-a');
    expect(await state.cursorTake(b, 'g', 't', 'q')).toBe('state-b');
  });

  it('null for a handle that was never stored (including a malformed one)', async () => {
    const { state } = await make();
    await state.cursorPut('g', 't', 'q', 's');
    expect(await state.cursorTake('A'.repeat(22), 'g', 't', 'q')).toBeNull();
    expect(await state.cursorTake('short', 'g', 't', 'q')).toBeNull();
    expect(await state.cursorTake('x'.repeat(300), 'g', 't', 'q')).toBeNull();
  });

  it('null when the grant, the tool or the query hash differs: each alone, and every case alike', async () => {
    const { state } = await make();
    const h = await state.cursorPut('grant-1', 'mail_search', 'hash-1', 'secret-state');
    expect(await state.cursorTake(h, 'grant-2', 'mail_search', 'hash-1')).toBeNull();
    expect(await state.cursorTake(h, 'grant-1', 'contacts_search', 'hash-1')).toBeNull();
    expect(await state.cursorTake(h, 'grant-1', 'mail_search', 'hash-2')).toBeNull();
    expect(await state.cursorTake(h, 'grant-2', 'contacts_search', 'hash-2')).toBeNull();
    expect(await state.cursorTake(h, 'Grant-1', 'mail_search', 'hash-1')).toBeNull();   // exact comparison, no case folding
    expect(await state.cursorTake(h, 'grant-1', 'mail_search', 'hash-1')).toBe('secret-state');   // the mismatches took nothing
  });

  it('a take does not consume the row: the same handle serves again and again', async () => {
    const s = await make();
    const h = await s.state.cursorPut('g', 't', 'q', 'once-more');
    for (let i = 0; i < 3; i++) expect(await s.state.cursorTake(h, 'g', 't', 'q')).toBe('once-more');
    expect(await rowCount(s)).toBe(1);
  });

  it('lives 1 hour: still there one millisecond before, gone at the hour (the row is not extended by takes)', async () => {
    const { state, clock } = await make();
    const h = await state.cursorPut('g', 't', 'q', 's');
    clock.advance(30 * MIN);
    expect(await state.cursorTake(h, 'g', 't', 'q')).toBe('s');
    clock.advance(30 * MIN - 1);
    expect(await state.cursorTake(h, 'g', 't', 'q')).toBe('s');
    clock.advance(1);
    expect(await state.cursorTake(h, 'g', 't', 'q')).toBeNull();
    clock.advance(HOUR);
    expect(await state.cursorTake(h, 'g', 't', 'q')).toBeNull();
  });

  it('the lifetime counts from each put (a later put outlives an earlier one)', async () => {
    const { state, clock } = await make();
    const early = await state.cursorPut('g', 't', 'q', 'early');
    clock.advance(40 * MIN);
    const late = await state.cursorPut('g', 't', 'q', 'late');
    clock.advance(30 * MIN);
    expect(await state.cursorTake(early, 'g', 't', 'q')).toBeNull();
    expect(await state.cursorTake(late, 'g', 't', 'q')).toBe('late');
  });

  it('accepts a state of exactly 64 KiB and refuses one character more (nothing stored)', async () => {
    const s = await make();
    const h = await s.state.cursorPut('g', 't', 'q', 'x'.repeat(MAX_STATE));
    expect((await s.state.cursorTake(h, 'g', 't', 'q'))?.length).toBe(MAX_STATE);
    await expectInvalid(s.state.cursorPut('g', 't', 'q', 'x'.repeat(MAX_STATE + 1)));
    expect(await rowCount(s)).toBe(1);
  });

  it('refuses a bad argument as an invalid argument naming it, and stores nothing', async () => {
    const s = await make();
    const bad: [string, () => Promise<unknown>][] = [
      ['grant', () => s.state.cursorPut('', 't', 'q', 's')],
      ['grant', () => s.state.cursorPut('g'.repeat(513), 't', 'q', 's')],
      ['grant', () => s.state.cursorPut(1 as unknown as string, 't', 'q', 's')],
      ['tool', () => s.state.cursorPut('g', '', 'q', 's')],
      ['tool', () => s.state.cursorPut('g', null as unknown as string, 'q', 's')],
      ['qhash', () => s.state.cursorPut('g', 't', '', 's')],
      ['qhash', () => s.state.cursorPut('g', 't', 'q'.repeat(513), 's')],
      ['state', () => s.state.cursorPut('g', 't', 'q', '')],
      ['state', () => s.state.cursorPut('g', 't', 'q', undefined as unknown as string)],
      ['state', () => s.state.cursorPut('g', 't', 'q', { a: 1 } as unknown as string)],
      ['handle', () => s.state.cursorTake(7 as unknown as string, 'g', 't', 'q')],
      ['handle', () => s.state.cursorTake('', 'g', 't', 'q')],
      ['grant', () => s.state.cursorTake('h', '', 't', 'q')],
      ['tool', () => s.state.cursorTake('h', 'g', undefined as unknown as string, 'q')],
      ['qhash', () => s.state.cursorTake('h', 'g', 't', ['q'] as unknown as string)],
    ];
    for (const [what, call] of bad) {
      const e: unknown = await call().then(() => undefined, (x: unknown) => x);
      await expectInvalid(Promise.reject(e));
      expect((e as Error).message, what).toMatch(new RegExp(`: invalid argument ${what}$`));
    }
    expect(await rowCount(s)).toBe(0);
  });

  it('evicts the oldest rows beyond 5,000, never the one just written', async () => {
    const s = await make();
    // 4,999 rows, all older than anything a put writes now.
    await seed(s, MAX_ROWS - 1, s.clock.now() + HOUR - 10_000);
    const first = await s.state.cursorPut('g', 't', 'q', 'first-new');
    expect(await rowCount(s)).toBe(MAX_ROWS);                       // exactly full: nothing evicted yet
    expect(await takeSeed(s, 0)).toBe('seed-state');
    s.clock.advance(1);
    const second = await s.state.cursorPut('g', 't', 'q', 'second-new');
    expect(await rowCount(s)).toBe(MAX_ROWS);                       // one in, one out
    expect(await takeSeed(s, 0)).toBeNull();                        // the oldest went
    expect(await takeSeed(s, 1)).toBe('seed-state');
    expect(await takeSeed(s, MAX_ROWS - 2)).toBe('seed-state');
    expect(await s.state.cursorTake(first, 'g', 't', 'q')).toBe('first-new');
    expect(await s.state.cursorTake(second, 'g', 't', 'q')).toBe('second-new');
  });

  it('never evicts the row just written, even when every stored row outlives it', async () => {
    const s = await make();
    await seed(s, MAX_ROWS, s.clock.now() + HOUR + 10_000);          // 5,000 rows, all expiring after a new put would
    const h = await s.state.cursorPut('g', 't', 'q', 'new');
    expect(await rowCount(s)).toBe(MAX_ROWS);
    expect(await s.state.cursorTake(h, 'g', 't', 'q')).toBe('new');   // the new row stayed
    expect(await takeSeed(s, 0)).toBeNull();                         // the earliest-expiring old row made room
    expect(await takeSeed(s, 1)).toBe('seed-state');
  });
});

describe('paging cursors: alarm sweep and storage (real Durable Object)', () => {
  it('the alarm removes expired rows only, and the rows left still answer', async () => {
    const s = await makeReal();
    const old = [await s.state.cursorPut('g', 't', 'q', 'old-1'), await s.state.cursorPut('g', 't', 'q', 'old-2'), await s.state.cursorPut('g', 't', 'q', 'old-3')];
    s.clock.advance(30 * MIN);
    const live = [await s.state.cursorPut('g', 't', 'q', 'live-1'), await s.state.cursorPut('g2', 't', 'q', 'live-2')];
    s.clock.advance(30 * MIN);   // the first three are now exactly expired (expires_at <= now), the others have 30 minutes left
    expect(await count(s, 'cursors')).toBe(5);
    expect(await runAlarm(s)).toBe(true);
    expect(await count(s, 'cursors')).toBe(2);
    expect((await sql<{ handle: string }>(s, 'SELECT handle FROM cursors ORDER BY handle')).map((r) => r.handle)).toEqual([...live].sort());
    for (const h of old) expect(await s.state.cursorTake(h, 'g', 't', 'q')).toBeNull();
    expect(await s.state.cursorTake(live[0]!, 'g', 't', 'q')).toBe('live-1');
    expect(await s.state.cursorTake(live[1]!, 'g2', 't', 'q')).toBe('live-2');
  });

  it('the alarm with nothing expired removes nothing', async () => {
    const s = await makeReal();
    await s.state.cursorPut('g', 't', 'q', 'a');
    await s.state.cursorPut('g', 't', 'q', 'b');
    s.clock.advance(59 * MIN);
    expect(await runAlarm(s)).toBe(true);
    expect(await count(s, 'cursors')).toBe(2);
  });

  it('the sweep is bounded: a run deletes at most 1,000 expired rows, a later run the rest, and live rows survive both', async () => {
    const s = await makeReal();
    await seed(s, 1_200, s.clock.now() - HOUR);                      // 1,200 expired rows
    const live = await s.state.cursorPut('g', 't', 'q', 'live');
    expect(await runAlarm(s)).toBe(true);
    expect(await count(s, 'cursors')).toBe(201);                     // 200 expired + the live one
    expect(await s.state.cursorTake(live, 'g', 't', 'q')).toBe('live');
    expect(await runAlarm(s)).toBe(true);
    expect(await count(s, 'cursors')).toBe(1);
    expect(await s.state.cursorTake(live, 'g', 't', 'q')).toBe('live');
  });

  it('stores one row per put, the handle as the key, bound columns as given, expiry one hour after the clock', async () => {
    const s = await makeReal();
    const h = await s.state.cursorPut('grant-1', 'mail_search', 'hash-1', 'the-state');
    expect(await sql(s, 'SELECT handle, grant_id, tool, qhash, state, expires_at FROM cursors')).toEqual([
      { handle: h, grant_id: 'grant-1', tool: 'mail_search', qhash: 'hash-1', state: 'the-state', expires_at: s.clock.now() + HOUR },
    ]);
  });

  it('an expired row is not served even before the alarm has removed it', async () => {
    const s = await makeReal();
    const h = await s.state.cursorPut('g', 't', 'q', 's');
    s.clock.advance(HOUR + 1);
    expect(await count(s, 'cursors')).toBe(1);
    expect(await s.state.cursorTake(h, 'g', 't', 'q')).toBeNull();
    expect(await count(s, 'cursors')).toBe(1);                       // a take never deletes
  });
});
