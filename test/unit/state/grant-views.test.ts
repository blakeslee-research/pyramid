// Grant views (schema v4 `grant_views`, deploy D6b; first caller D7a): grantViewPut upserts the view of (grant, config hash),
// grantViewGet reads it back (or the grant's most recently used one for a null hash) and refreshes its time. Bounds: 8 rows
// per grant, 1,024 in total (the least recently used evicted, never the row just written); the alarm sweeps rows unused for
// 400 days, at most 1,000 per run. The v4 columns hold it as is (no migration): grant_id, config_hash, view_json,
// computed_at. Behaviour on BOTH the real Durable Object and FakeState; the alarm sweep and the raw rows on the real one.
import { describe, expect, it } from 'vitest';
import type { FakeState } from '../../fakes/fake-state';
import { count, DAY, describeBoth, expectInvalid, makeFake, makeReal, MIN, runAlarm, sql, type Subject } from './helpers';

const hash = (n: number): string => n.toString(16).padStart(64, '0');
const G = 'AbCdEfGhIjKlMnOp';   // a provider grant id (16 url-safe characters)
const VIEW = '{"tags":"*"}';

async function rowCount(s: Subject): Promise<number> {
  return s.stub === null ? (s.state as FakeState).grantViews.size : count(s, 'grant_views');
}

describeBoth('grant views', (make) => {
  it('put then get by hash returns the view and the time of the get; an unknown hash or grant is null', async () => {
    const s = await make();
    await s.state.grantViewPut(G, hash(1), VIEW);
    s.clock.advance(MIN);
    expect(await s.state.grantViewGet(G, hash(1))).toEqual({ configHash: hash(1), view: VIEW, at: s.clock.now() });
    expect(await s.state.grantViewGet(G, hash(2))).toBeNull();
    expect(await s.state.grantViewGet('OtherGrant', hash(1))).toBeNull();
    expect(await s.state.grantViewGet('OtherGrant', null)).toBeNull();
  });

  it('a put of the same (grant, hash) replaces the view (one row)', async () => {
    const s = await make();
    await s.state.grantViewPut(G, hash(1), VIEW);
    await s.state.grantViewPut(G, hash(1), '{"tags":["work"]}');
    expect((await s.state.grantViewGet(G, hash(1)))?.view).toBe('{"tags":["work"]}');
    expect(await rowCount(s)).toBe(1);
  });

  it('a null hash returns the most recently used row of the grant, and a get makes its row the most recent', async () => {
    const s = await make();
    await s.state.grantViewPut(G, hash(1), '{"n":1}');
    s.clock.advance(MIN);
    await s.state.grantViewPut(G, hash(2), '{"n":2}');
    expect((await s.state.grantViewGet(G, null))?.configHash).toBe(hash(2));
    s.clock.advance(MIN);
    await s.state.grantViewGet(G, hash(1));
    expect(await s.state.grantViewGet(G, null)).toEqual({ configHash: hash(1), view: '{"n":1}', at: s.clock.now() });
  });

  it('refuses malformed arguments and writes nothing', async () => {
    const s = await make();
    await expectInvalid(s.state.grantViewPut('', hash(1), VIEW));
    await expectInvalid(s.state.grantViewPut('a'.repeat(65), hash(1), VIEW));
    await expectInvalid(s.state.grantViewPut('g:none', hash(1), VIEW));
    await expectInvalid(s.state.grantViewPut(G, 'A'.repeat(64), VIEW));
    await expectInvalid(s.state.grantViewPut(G, hash(1).slice(1), VIEW));
    await expectInvalid(s.state.grantViewPut(G, hash(1), 'not json'));
    await expectInvalid(s.state.grantViewPut(G, hash(1), ''));
    await expectInvalid(s.state.grantViewPut(G, hash(1), `"${'x'.repeat(16_383)}"`));
    await expectInvalid(s.state.grantViewPut(G, hash(1), 42 as unknown as string));
    await expectInvalid(s.state.grantViewGet(G, 'nothex'));
    await expectInvalid(s.state.grantViewGet('', null));
    expect(await rowCount(s)).toBe(0);
    // The largest view accepted: exactly 16,384 characters of JSON text.
    await s.state.grantViewPut(G, hash(1), `"${'x'.repeat(16_382)}"`);
    expect(await rowCount(s)).toBe(1);
  });

  it('keeps at most 8 rows per grant: the least recently used goes, never the row just written; other grants untouched', async () => {
    const s = await make();
    await s.state.grantViewPut('OtherGrant', hash(100), VIEW);
    for (let i = 1; i <= 8; i++) {
      await s.state.grantViewPut(G, hash(i), VIEW);
      s.clock.advance(MIN);
    }
    await s.state.grantViewGet(G, hash(1));   // row 1 is now the most recently used
    s.clock.advance(MIN);
    await s.state.grantViewPut(G, hash(9), VIEW);
    expect(await s.state.grantViewGet(G, hash(2))).toBeNull();
    for (const i of [1, 3, 4, 5, 6, 7, 8, 9]) expect(await s.state.grantViewGet(G, hash(i)), String(i)).not.toBeNull();
    expect(await s.state.grantViewGet('OtherGrant', hash(100))).not.toBeNull();
    expect(await rowCount(s)).toBe(9);
  });
});

describe('grant views: total bound (FakeState mirror and real object)', () => {
  for (const variant of ['fake', 'real'] as const) {
    it(`${variant}: at most 1,024 rows in total, the least recently used evicted, never the new row`, async () => {
      const s = variant === 'fake' ? makeFake() : await makeReal();
      if (s.stub === null) {
        const fake = s.state as FakeState;
        for (let i = 0; i < 1_024; i++) {
          fake.grantViews.set(`g${i}\u0000${hash(i)}`, { grant: `g${i}`, configHash: hash(i), view: VIEW, at: s.clock.now() - 1_024 + i, seq: -1_024 + i });
        }
      } else {
        await sql(s, `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM c WHERE i + 1 < 1024)
          INSERT INTO grant_views (grant_id, config_hash, view_json, computed_at)
          SELECT 'g' || i, printf('%064x', i), ?, ? - 1024 + i FROM c`, VIEW, s.clock.now());
      }
      expect(await rowCount(s)).toBe(1_024);
      await s.state.grantViewPut(G, hash(5_000), VIEW);
      expect(await rowCount(s)).toBe(1_024);
      expect(await s.state.grantViewGet('g0', hash(0))).toBeNull();
      expect(await s.state.grantViewGet('g1', hash(1))).not.toBeNull();
      expect(await s.state.grantViewGet(G, hash(5_000))).not.toBeNull();
    });
  }
});

describe('grant views: storage and the alarm sweep (real Durable Object)', () => {
  it('stores the four values in the v4 columns (widened keeps its default 0)', async () => {
    const s = await makeReal();
    await s.state.grantViewPut(G, hash(7), VIEW);
    expect(await sql(s, 'SELECT grant_id, config_hash, view_json, widened, computed_at FROM grant_views')).toEqual([
      { grant_id: G, config_hash: hash(7), view_json: VIEW, widened: 0, computed_at: s.clock.now() },
    ]);
  });

  it('the alarm removes rows unused for 400 days and keeps the others; a get resets the age', async () => {
    const s = await makeReal();
    await s.state.grantViewPut(G, hash(1), VIEW);
    await s.state.grantViewPut(G, hash(2), VIEW);
    s.clock.advance(399 * DAY);
    await s.state.grantViewGet(G, hash(2));
    s.clock.advance(DAY);
    await runAlarm(s);
    expect(await s.state.grantViewGet(G, hash(1))).toBeNull();
    expect(await s.state.grantViewGet(G, hash(2))).not.toBeNull();
  });

  it('the sweep is bounded: at most 1,000 rows per run, the rest on the next', async () => {
    const s = await makeReal();
    await sql(s, `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM c WHERE i + 1 < 1024)
      INSERT INTO grant_views (grant_id, config_hash, view_json, computed_at) SELECT 'g' || i, printf('%064x', i), ?, ? FROM c`,
    VIEW, s.clock.now() - 401 * DAY);
    await runAlarm(s);
    expect(await count(s, 'grant_views')).toBe(24);
    await runAlarm(s);
    expect(await count(s, 'grant_views')).toBe(0);
  });

  it('the fake mirrors the sweep (test helper)', async () => {
    const s = makeFake();
    const fake = s.state as FakeState;
    await s.state.grantViewPut(G, hash(1), VIEW);
    s.clock.advance(400 * DAY);
    expect(fake.sweepGrantViews()).toBe(1);
    expect(await s.state.grantViewGet(G, hash(1))).toBeNull();
  });
});
