// Quotas (SEC-22): enforced atomically, all-or-nothing, per UTC day or per minute; amount 0 reads.
import { expect, it } from 'vitest';
import type { DailyQuotaKey, QuotaKey } from '../../../src/core/state';
import { DAY, describeBoth, expectInvalid, MIN } from './helpers';

describeBoth('quota (SEC-22)', (make) => {
  it('consumes up to the limit, then refuses without consuming', async () => {
    const { state } = await make();
    expect(await state.consumeQuota('send', 1, 3, 'utc-day')).toEqual({ allowed: true, used: 1, limit: 3 });
    expect(await state.consumeQuota('send', 2, 3, 'utc-day')).toEqual({ allowed: true, used: 3, limit: 3 });
    expect(await state.consumeQuota('send', 1, 3, 'utc-day')).toEqual({ allowed: false, used: 3, limit: 3 });
  });

  it('is all-or-nothing for multi-unit amounts', async () => {
    const { state } = await make();
    await state.consumeQuota('mail-updates', 8, 10, 'utc-day');
    expect(await state.consumeQuota('mail-updates', 3, 10, 'utc-day')).toEqual({ allowed: false, used: 8, limit: 10 });
    expect(await state.consumeQuota('mail-updates', 2, 10, 'utc-day')).toEqual({ allowed: true, used: 10, limit: 10 });
  });

  it('amount 0 reads the usage', async () => {
    const { state } = await make();
    expect(await state.consumeQuota('drafts', 0, 100, 'utc-day')).toEqual({ allowed: true, used: 0, limit: 100 });
    await state.consumeQuota('drafts', 4, 100, 'utc-day');
    expect(await state.consumeQuota('drafts', 0, 100, 'utc-day')).toEqual({ allowed: true, used: 4, limit: 100 });
    expect(await state.consumeQuota('drafts', 0, 2, 'utc-day')).toEqual({ allowed: false, used: 4, limit: 2 });
  });

  it('limit 0 refuses everything but reads', async () => {
    const { state } = await make();
    expect(await state.consumeQuota('deletes', 1, 0, 'utc-day')).toEqual({ allowed: false, used: 0, limit: 0 });
    expect(await state.consumeQuota('deletes', 0, 0, 'utc-day')).toEqual({ allowed: true, used: 0, limit: 0 });
  });

  it('the utc-day window resets at 00:00 UTC', async () => {
    const { state, clock } = await make();
    clock.set(Date.UTC(2026, 10, 11, 23, 59, 59, 999));
    await state.consumeQuota('send', 25, 25, 'utc-day');
    expect((await state.consumeQuota('send', 1, 25, 'utc-day')).allowed).toBe(false);
    clock.advance(1);
    expect(await state.consumeQuota('send', 1, 25, 'utc-day')).toEqual({ allowed: true, used: 1, limit: 25 });
    clock.advance(DAY - 1);
    expect(await state.consumeQuota('send', 0, 25, 'utc-day')).toEqual({ allowed: true, used: 1, limit: 25 });
  });

  it('the minute window resets every minute', async () => {
    const { state, clock } = await make();
    clock.set(Date.UTC(2026, 10, 11, 12, 0, 0));
    for (let i = 0; i < 20; i++) expect((await state.consumeQuota('imap-logins', 1, 20, 'minute')).allowed).toBe(true);
    expect((await state.consumeQuota('imap-logins', 1, 20, 'minute')).allowed).toBe(false);
    clock.advance(MIN);
    expect(await state.consumeQuota('imap-logins', 1, 20, 'minute')).toEqual({ allowed: true, used: 1, limit: 20 });
  });

  it('keys are independent', async () => {
    const { state } = await make();
    await state.consumeQuota('calendar-writes', 5, 5, 'utc-day');
    expect(await state.consumeQuota('contact-writes', 1, 5, 'utc-day')).toEqual({ allowed: true, used: 1, limit: 5 });
  });

  it('concurrent consumption at the limit: exactly the limit is allowed', async () => {
    const { state } = await make();
    const results = await Promise.all(Array.from({ length: 20 }, () => state.consumeQuota('send', 1, 5, 'utc-day')));
    expect(results.filter((r) => r.allowed)).toHaveLength(5);
    expect(results.filter((r) => r.allowed).map((r) => r.used).sort((a, b) => a - b)).toEqual([1, 2, 3, 4, 5]);
    expect(await state.consumeQuota('send', 0, 5, 'utc-day')).toEqual({ allowed: true, used: 5, limit: 5 });

    const multi = await Promise.all(Array.from({ length: 10 }, () => state.consumeQuota('mail-updates', 3, 10, 'utc-day')));
    expect(multi.filter((r) => r.allowed)).toHaveLength(3);
    expect((await state.consumeQuota('mail-updates', 0, 10, 'utc-day')).used).toBe(9);
  });

  it('validates arguments', async () => {
    const { state } = await make();
    await expectInvalid(state.consumeQuota('sends' as QuotaKey, 1, 5, 'utc-day'));
    await expectInvalid(state.consumeQuota('send', -1, 5, 'utc-day'));
    await expectInvalid(state.consumeQuota('send', 0.5, 5, 'utc-day'));
    await expectInvalid(state.consumeQuota('send', Number.NaN, 5, 'utc-day'));
    await expectInvalid(state.consumeQuota('send', 1, -5, 'utc-day'));
    await expectInvalid(state.consumeQuota('send', 1, Number.POSITIVE_INFINITY, 'utc-day'));
    await expectInvalid(state.consumeQuota('send', 1, 5, 'hour' as 'minute'));
    expect((await state.consumeQuota('send', 0, 5, 'utc-day')).used).toBe(0);
  });
});

// countQuota: the non-enforcing per-day count used when the owner has configured no cap for an action family.
describeBoth('countQuota (no cap configured: count, never refuse)', (make) => {
  it('always adds, far past any old default, and returns the running total; 0 reads', async () => {
    const { state } = await make();
    expect(await state.countQuota('send', 0)).toEqual({ used: 0 });
    expect(await state.countQuota('send', 1)).toEqual({ used: 1 });
    expect(await state.countQuota('send', 999)).toEqual({ used: 1000 });
    expect(await state.countQuota('send', 0)).toEqual({ used: 1000 });
  });

  it('shares the counter with consumeQuota (utc-day): a cap set later the same day sees the counted usage', async () => {
    const { state } = await make();
    await state.countQuota('mail-trash', 40);
    expect(await state.consumeQuota('mail-trash', 0, 50, 'utc-day')).toEqual({ allowed: true, used: 40, limit: 50 });
    expect(await state.consumeQuota('mail-trash', 11, 50, 'utc-day')).toEqual({ allowed: false, used: 40, limit: 50 });
    expect(await state.consumeQuota('mail-trash', 10, 50, 'utc-day')).toEqual({ allowed: true, used: 50, limit: 50 });
    expect(await state.countQuota('mail-trash', 5)).toEqual({ used: 55 });
    expect((await state.consumeQuota('mail-trash', 0, 50, 'utc-day')).used).toBe(55);
  });

  it('resets at 00:00 UTC; keys are independent', async () => {
    const { state, clock } = await make();
    clock.set(Date.UTC(2026, 10, 11, 23, 59, 59, 999));
    await state.countQuota('deletes', 7);
    expect(await state.countQuota('contact-writes', 0)).toEqual({ used: 0 });
    clock.advance(1);
    expect(await state.countQuota('deletes', 0)).toEqual({ used: 0 });
    expect(await state.countQuota('deletes', 1)).toEqual({ used: 1 });
  });

  it('concurrent counts are never lost', async () => {
    const { state } = await make();
    const results = await Promise.all(Array.from({ length: 30 }, () => state.countQuota('calendar-writes', 2)));
    expect(results.map((r) => r.used).sort((a, b) => a - b)).toEqual(Array.from({ length: 30 }, (_v, i) => 2 * (i + 1)));
    expect(await state.countQuota('calendar-writes', 0)).toEqual({ used: 60 });
  });

  it('saturates at Number.MAX_SAFE_INTEGER instead of losing precision', async () => {
    const { state } = await make();
    await state.countQuota('drafts', Number.MAX_SAFE_INTEGER - 1);
    expect(await state.countQuota('drafts', 5)).toEqual({ used: Number.MAX_SAFE_INTEGER });
    expect(await state.countQuota('drafts', 1e300)).toEqual({ used: Number.MAX_SAFE_INTEGER });
  });

  it('validates arguments: only the per-day action keys (never imap-logins), non-negative integer amounts', async () => {
    const { state } = await make();
    await expectInvalid(state.countQuota('imap-logins' as DailyQuotaKey, 1));
    await expectInvalid(state.countQuota('sends' as DailyQuotaKey, 1));
    await expectInvalid(state.countQuota('send', -1));
    await expectInvalid(state.countQuota('send', 0.5));
    await expectInvalid(state.countQuota('send', Number.NaN));
    await expectInvalid(state.countQuota('send', Number.POSITIVE_INFINITY));
    await expectInvalid(state.countQuota('send', '1' as unknown as number));
    expect(await state.countQuota('send', 0)).toEqual({ used: 0 });
    // The per-minute login quota is untouched by any of the above.
    expect(await state.consumeQuota('imap-logins', 0, 20, 'minute')).toEqual({ allowed: true, used: 0, limit: 20 });
  });
});

// D2 (GATEWAY-DESIGN §8.4): the widened key forms are accepted, kept apart from today's counters, and window-checked.
describeBoth('quota: scoped keys (D2)', (make) => {
  it('accepts global, tag and account daily keys in the UTC-day window, each a separate counter from the bare key', async () => {
    const { state } = await make();
    await state.consumeQuota('send', 2, 10, 'utc-day');
    expect(await state.consumeQuota('send@g', 1, 10, 'utc-day')).toEqual({ allowed: true, used: 1, limit: 10 });
    expect(await state.consumeQuota('send@t:work', 3, 10, 'utc-day')).toEqual({ allowed: true, used: 3, limit: 10 });
    expect(await state.consumeQuota('send@a:m365', 4, 10, 'utc-day')).toEqual({ allowed: true, used: 4, limit: 10 });
    expect(await state.countQuota('send@a:m365', 1)).toEqual({ used: 5 });
    expect(await state.consumeQuota('send', 0, 10, 'utc-day')).toEqual({ allowed: true, used: 2, limit: 10 });
  });

  it('accepts per-account login keys in the minute window, separate from imap-logins', async () => {
    const { state } = await make();
    expect(await state.consumeQuota('imap-logins@a:m365', 1, 20, 'minute')).toEqual({ allowed: true, used: 1, limit: 20 });
    expect(await state.consumeQuota('imap-logins', 0, 20, 'minute')).toEqual({ allowed: true, used: 0, limit: 20 });
  });

  it('refuses a scoped key in the wrong window, icloud-suffixed keys and malformed scopes', async () => {
    const { state } = await make();
    await expectInvalid(state.consumeQuota('send@g', 1, 5, 'minute'));
    await expectInvalid(state.consumeQuota('imap-logins@a:m365', 1, 5, 'utc-day'));
    for (const k of ['send@a:icloud', 'imap-logins@a:icloud', 'send@t:Work', 'send@x', `send@a:a${'b'.repeat(31)}`, 'imap-logins@g']) {
      await expectInvalid(state.consumeQuota(k as QuotaKey, 1, 5, 'utc-day'));
      await expectInvalid(state.consumeQuota(k as QuotaKey, 1, 5, 'minute'));
    }
    await expectInvalid(state.countQuota('imap-logins@a:m365' as DailyQuotaKey, 1));
    await expectInvalid(state.countQuota('send@a:icloud' as DailyQuotaKey, 1));
    expect(await state.countQuota('send', 0)).toEqual({ used: 0 });
  });
});
