// consumeQuotas (GATEWAY-DESIGN §8.2, §13.4; D2 ships it with no caller): several per-UTC-day counters charged
// all-or-nothing in one transaction, on the same rows as consumeQuota/countQuota. Runs against the real Durable Object
// and the fake.
import { expect, it } from 'vitest';
import type { QuotaItem } from '../../../src/core/state';
import { DAY, describeBoth, expectInvalid, sql } from './helpers';

const item = (key: QuotaItem['key'], amount: number, limit: number | null): QuotaItem => ({ key, amount, limit });

describeBoth('consumeQuotas', (make) => {
  it('charges every item when all fit and returns the new totals in order', async () => {
    const { state } = await make();
    expect(await state.consumeQuotas([item('send', 1, 5), item('send@g', 1, 10), item('send@t:work', 2, null)]))
      .toEqual({ allowed: true, used: [1, 1, 2] });
    expect(await state.consumeQuotas([item('send', 4, 5), item('send@g', 1, 10)])).toEqual({ allowed: true, used: [5, 2] });
  });

  it('is all-or-nothing: a later refused item leaves every row unchanged and names the first refused index', async () => {
    const s = await make();
    const { state } = s;
    await state.consumeQuota('drafts', 3, 100, 'utc-day');
    await state.countQuota('drafts@g', 7);
    const r = await state.consumeQuotas([item('drafts', 1, 100), item('drafts@g', 4, 10), item('drafts@a:m365', 1, 0)]);
    expect(r).toEqual({ allowed: false, index: 1, used: 7, limit: 10 });
    expect(await state.countQuota('drafts', 0)).toEqual({ used: 3 });
    expect(await state.countQuota('drafts@g', 0)).toEqual({ used: 7 });
    expect(await state.countQuota('drafts@a:m365', 0)).toEqual({ used: 0 });
    if (s.impl === 'real') expect(await sql(s, "SELECT key FROM quotas WHERE key = 'drafts@a:m365'")).toEqual([]);
  });

  it('a null limit only counts (never refused, saturating like countQuota); amount 0 reads', async () => {
    const { state } = await make();
    expect(await state.consumeQuotas([item('deletes@t:x', 1e6, null)])).toEqual({ allowed: true, used: [1e6] });
    await state.countQuota('deletes@t:x', Number.MAX_SAFE_INTEGER - 2e6);
    expect(await state.consumeQuotas([item('deletes@t:x', 1e300, null)])).toEqual({ allowed: true, used: [Number.MAX_SAFE_INTEGER] });
    expect(await state.consumeQuotas([item('deletes', 0, 0), item('deletes@t:x', 0, null)])).toEqual({ allowed: true, used: [0, Number.MAX_SAFE_INTEGER] });
  });

  it('a capped item already over its limit is refused even with amount 0 (as consumeQuota)', async () => {
    const { state } = await make();
    await state.countQuota('mail-trash', 4);
    expect(await state.consumeQuotas([item('mail-trash', 0, 2)])).toEqual({ allowed: false, index: 0, used: 4, limit: 2 });
  });

  it('shares rows with consumeQuota and countQuota for the same key', async () => {
    const { state } = await make();
    await state.consumeQuota('calendar-writes', 2, 10, 'utc-day');
    await state.countQuota('calendar-writes@a:m365', 5);
    expect(await state.consumeQuotas([item('calendar-writes', 3, 10), item('calendar-writes@a:m365', 1, null)])).toEqual({ allowed: true, used: [5, 6] });
    expect(await state.consumeQuota('calendar-writes', 0, 10, 'utc-day')).toEqual({ allowed: true, used: 5, limit: 10 });
    expect(await state.consumeQuota('calendar-writes@a:m365', 0, 10, 'utc-day')).toEqual({ allowed: true, used: 6, limit: 10 });
    expect(await state.countQuota('calendar-writes', 0)).toEqual({ used: 5 });
  });

  it('the window is the UTC day: rows roll over at 00:00 UTC', async () => {
    const { state, clock } = await make();
    clock.set(Date.UTC(2026, 10, 11, 23, 59, 59, 999));
    expect(await state.consumeQuotas([item('send', 2, 2), item('send@g', 1, null)])).toEqual({ allowed: true, used: [2, 1] });
    expect((await state.consumeQuotas([item('send', 1, 2)])).allowed).toBe(false);
    clock.advance(1);
    expect(await state.consumeQuotas([item('send', 1, 2), item('send@g', 1, null)])).toEqual({ allowed: true, used: [1, 1] });
    clock.advance(DAY - 1);
    expect(await state.countQuota('send', 0)).toEqual({ used: 1 });
  });

  it('concurrent batches never over-consume', async () => {
    const { state } = await make();
    const results = await Promise.all(Array.from({ length: 12 }, () => state.consumeQuotas([item('send', 1, 5), item('send@g', 1, null)])));
    expect(results.filter((r) => r.allowed)).toHaveLength(5);
    expect(await state.countQuota('send', 0)).toEqual({ used: 5 });
    expect(await state.countQuota('send@g', 0)).toEqual({ used: 5 });
  });

  it('validates its argument and writes nothing on any violation', async () => {
    const { state } = await make();
    const reject = (v: unknown): Promise<void> => expectInvalid(state.consumeQuotas(v as QuotaItem[]));
    await reject([]);
    await reject(Array.from({ length: 33 }, (_v, i) => item(i === 0 ? 'send' : (`send@t:t${i}` as QuotaItem['key']), 1, null)));
    await reject([item('send', 1, 5), item('send', 1, 5)]);
    await reject([item('imap-logins' as QuotaItem['key'], 1, 5)]);
    await reject([item('imap-logins@a:m365' as QuotaItem['key'], 1, 5)]);
    await reject([item('send@a:icloud' as QuotaItem['key'], 1, 5)]);
    await reject([item('sends' as QuotaItem['key'], 1, 5)]);
    await reject([item('send', -1, 5)]);
    await reject([item('send', 0.5, 5)]);
    await reject([item('send', Number.NaN, 5)]);
    await reject([item('send', 1, -1)]);
    await reject([item('send', 1, 1.5)]);
    await reject([item('send', 1, Number.POSITIVE_INFINITY)]);
    await reject([{ key: 'send', amount: 1 }]);
    await reject([{ key: 'send', amount: 1, limit: 5, extra: true }]);
    await reject([{ key: 'send', amount: 1, limit: undefined }]);
    await reject([item('send', 1, 5), null]);
    await reject([['send', 1, 5]]);
    await reject('send');
    await reject(null);
    await reject({ 0: item('send', 1, 5), length: 1 });
    expect(await state.countQuota('send', 0)).toEqual({ used: 0 });
    expect(await state.consumeQuotas(Array.from({ length: 32 }, (_v, i) => item(i === 0 ? 'send' : (`send@t:t${i}` as QuotaItem['key']), 1, null))))
      .toMatchObject({ allowed: true });
  });
});
