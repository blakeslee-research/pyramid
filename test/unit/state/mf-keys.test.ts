// The mail-filter quota keys (S3 ships the grammar one deploy before the mail-filter step writes them: SEC-105, readers first,
// exactly as for the `web-` keys): `mf-classify@m:<account>`, `mf-classify@g`, `mf-withheld@m:<account>` and `mf-test@g`, for the
// UTC-day window only. `<account>` is the account-id grammar `[a-z][a-z0-9-]{1,30}` (`icloud` is allowed). Part 1 pins the grammar
// (pure functions); part 2 runs the real Durable Object and FakeState side by side (a divergence fails one of the two variants).
import { describe, expect, it } from 'vitest';
import type { QuotaItem } from '../../../src/core/state';
import {
  accountQuotaKeys, isDailyQuotaKey, isQuotaKey, LEGACY_QUOTA_KEYS, MF_CLASSIFY, MF_TEST, MF_WITHHELD, QUOTA_ACTIONS, quotaKeyFor, storageKeyFor,
} from '../../../src/state/state-keys';
import { DAY, describeBoth, expectInvalid, sql } from './helpers';

const LONG_ACCOUNT = `a${'b'.repeat(30)}`;      // 31 characters: the longest account id
const ACCOUNTS = ['icloud', 'ab', 'm365', 'gmail-2', 'a-b-c-9', LONG_ACCOUNT];
const BAD_ACCOUNTS = [
  '', 'a', `${LONG_ACCOUNT}b`, 'A1', 'aB', '1ab', '-ab', 'a_b', 'a.b', 'a b', 'a:b', 'a/b', 'a@b', 'ab\n', ' ab', 'ab ', 'ä-b', 'ab\u0000',
];
const NON_STRINGS: readonly unknown[] = [undefined, null, 0, 1, true, {}, [], ['mf-test@g'], Symbol.iterator];

const GOOD = ['mf-classify@g', 'mf-test@g', ...ACCOUNTS.map((a) => `mf-classify@m:${a}`), ...ACCOUNTS.map((a) => `mf-withheld@m:${a}`), ...ACCOUNTS.map((a) => `mf-unchecked@m:${a}`)];

describe('the mail-filter quota keys: the grammar (no writer until the mail-filter step)', () => {
  it('the action names', () => {
    expect(MF_CLASSIFY).toBe('mf-classify');
    expect(MF_WITHHELD).toBe('mf-withheld');
    expect(MF_TEST).toBe('mf-test');
  });

  it('all four forms are per-UTC-day keys: the UTC-day window and the daily validator accept them, the minute window never', () => {
    for (const k of GOOD) {
      expect(isQuotaKey(k, 'utc-day'), k).toBe(true);
      expect(isQuotaKey(k, 'minute'), k).toBe(false);
      expect(isDailyQuotaKey(k), k).toBe(true);
    }
    // exactly the four forms: two global, two per account
    expect(GOOD).toContain('mf-classify@m:icloud');
    expect(GOOD).toContain('mf-withheld@m:icloud');
  });

  it('refuses a missing or malformed account, the wrong scope letter, the wrong action for a scope, an unknown action and look-alikes, in both windows', () => {
    const bad = [
      ...BAD_ACCOUNTS.map((a) => `mf-classify@m:${a}`), ...BAD_ACCOUNTS.map((a) => `mf-withheld@m:${a}`),
      // no scope, a wrong scope letter (the account scope of the daily actions is `a:`, a mail account's is `m:` here)
      'mf-classify', 'mf-withheld', 'mf-test', 'mf-classify@', 'mf-classify@m', 'mf-classify@m:',
      'mf-classify@a:x', 'mf-classify@a:m365', 'mf-classify@a:icloud', 'mf-withheld@a:m365', 'mf-classify@t:work', 'mf-classify@w:ab', 'mf-classify@x:ab',
      'mf-classify@M:ab', 'mf-classify@G', 'mf-classify@g ', 'mf-classify@g@g', 'mf-classify@g:ab', 'mf-classify@m:ab@g', 'mf-classify@m:ab@m:cd', 'mf-classify@m:ab:cd',
      // the actions that exist only as global (`mf-test`) or only per account (`mf-withheld`)
      'mf-withheld@g', 'mf-unchecked@g', 'mf-unchecked', 'mf-unchecked@m:', 'mf-test@m:ab', 'mf-test@m:icloud', 'mf-test@a:ab', 'mf-test@t:work', 'mf-test@w:ab', 'mf-test@',
      // an unknown mf- action, the minute spelling, other names and case
      'mf-minute@g', 'mf-minute@m:ab', 'mf-classify-x@g', 'mf-classifys@g', 'mf-classif@g', 'mf-@g', 'mf@g', 'mf-unknown@g', 'mf-unknown@m:ab',
      'MF-CLASSIFY@g', 'Mf-Test@g', 'mf_classify@g', 'mf-classify_@g', 'web-classify@g', 'send@m:ab', 'imap-logins@m:ab', 'web-calls@m:ab', '@m:ab', 'm:ab', '@g',
    ];
    for (const k of bad) {
      for (const w of ['utc-day', 'minute']) expect(isQuotaKey(k, w), `${JSON.stringify(k)} ${w}`).toBe(false);
      expect(isDailyQuotaKey(k), JSON.stringify(k)).toBe(false);
    }
    // an unknown window stays refused for a good key
    for (const w of ['hour', '', 'UTC-DAY', undefined, null, 1]) for (const k of ['mf-classify@g', 'mf-classify@m:ab', 'mf-test@g']) expect(isQuotaKey(k, w), `${k} ${String(w)}`).toBe(false);
    for (const k of NON_STRINGS) { expect(isQuotaKey(k, 'utc-day')).toBe(false); expect(isDailyQuotaKey(k)).toBe(false); }
  });

  it("the widening leaves today's keys exactly as they were, the builders unable to make an mf- key, and the per-account purge list without one", () => {
    expect([...LEGACY_QUOTA_KEYS]).toEqual([...QUOTA_ACTIONS, 'imap-logins']);
    for (const k of LEGACY_QUOTA_KEYS) for (const w of ['utc-day', 'minute']) expect(isQuotaKey(k, w), `${k} ${w}`).toBe(true);
    // accountPurge deletes exactly these rows of one account; an mf- row expires with its day and needs none
    expect(accountQuotaKeys('m365')).toEqual([...QUOTA_ACTIONS.map((a) => `${a}@a:m365`), 'imap-logins@a:m365']);
    expect(accountQuotaKeys('m365').some((k) => k.startsWith('mf-'))).toBe(false);
    // no builder makes an mf- key from an action name, for any account (icloud included) or scope
    for (const a of QUOTA_ACTIONS) {
      expect(quotaKeyFor('global', a).startsWith('mf-')).toBe(false);
      expect(quotaKeyFor('account:m365', a).startsWith('mf-')).toBe(false);
      expect(quotaKeyFor('account:icloud', a).startsWith('mf-')).toBe(false);
      expect(storageKeyFor('icloud', { quota: a }).startsWith('mf-')).toBe(false);
    }
    for (const name of ['mf-classify', 'mf-withheld', 'mf-test', 'mf-classify@g']) {
      expect(() => quotaKeyFor('global', name as 'send'), name).toThrow(/state-keys/);
      expect(() => quotaKeyFor('account:m365', name as 'send'), name).toThrow(/state-keys/);
      expect(() => quotaKeyFor('account:icloud', name as 'send'), name).toThrow(/state-keys/);
      expect(() => storageKeyFor('m365', { quota: name as 'send' }), name).toThrow(/state-keys/);
      expect(() => storageKeyFor('icloud', { quota: name as 'send' }), name).toThrow(/state-keys/);
    }
  });
});

const item = (key: string, amount: number, limit: number | null): QuotaItem => ({ key: key as QuotaItem['key'], amount, limit });

describeBoth('the mail-filter quota keys on the Durable Object and on the fake', (make) => {
  it('consumeQuotas over [mf-classify@m:<account>, mf-classify@g] counts both and enforces a limit, all or nothing', async () => {
    const s = await make();
    const { state } = s;
    expect(await state.consumeQuotas([item('mf-classify@m:m365', 1, 2), item('mf-classify@g', 1, 3)])).toEqual({ allowed: true, used: [1, 1] });
    expect(await state.consumeQuotas([item('mf-classify@m:m365', 1, 2), item('mf-classify@g', 1, 3)])).toEqual({ allowed: true, used: [2, 2] });
    // the account's limit (2) is reached: the first item is refused and the global counter is not charged
    expect(await state.consumeQuotas([item('mf-classify@m:m365', 1, 2), item('mf-classify@g', 1, 3)])).toEqual({ allowed: false, index: 0, used: 2, limit: 2 });
    expect(await state.countQuota('mf-classify@g', 0)).toEqual({ used: 2 });
    // another account has its own counter; the global limit (3) then refuses the second item and the account counter stays unwritten
    expect(await state.consumeQuotas([item('mf-classify@m:gmail-2', 1, 2), item('mf-classify@g', 2, 3)])).toEqual({ allowed: false, index: 1, used: 2, limit: 3 });
    expect(await state.countQuota('mf-classify@m:gmail-2', 0)).toEqual({ used: 0 });
    expect(await state.consumeQuotas([item('mf-classify@m:gmail-2', 1, 2), item('mf-classify@g', 1, 3)])).toEqual({ allowed: true, used: [1, 3] });
    if (s.impl === 'real') {
      const rows = await sql<{ key: string }>(s, `SELECT key FROM quotas WHERE key LIKE 'mf-%' ORDER BY key`);
      expect(rows.map((r) => r.key)).toEqual(['mf-classify@g', 'mf-classify@m:gmail-2', 'mf-classify@m:m365']);
    }
  });

  it('amount 0 reads without writing, for each of the four forms (and a capped read over its limit is refused, as for any key)', async () => {
    const s = await make();
    const { state } = s;
    const keys = ['mf-classify@m:icloud', 'mf-classify@g', 'mf-withheld@m:icloud', 'mf-test@g'];
    expect(await state.consumeQuotas(keys.map((k) => item(k, 0, 5)))).toEqual({ allowed: true, used: [0, 0, 0, 0] });
    for (const k of keys) expect(await state.countQuota(k as QuotaItem['key'], 0), k).toEqual({ used: 0 });
    for (const k of keys) expect(await state.consumeQuota(k as QuotaItem['key'], 0, 5, 'utc-day'), k).toEqual({ allowed: true, used: 0, limit: 5 });
    if (s.impl === 'real') expect(await sql(s, `SELECT key FROM quotas WHERE key LIKE 'mf-%'`)).toEqual([]);
    // the keys count independently: a write to one leaves the others at 0, and a read then sees it
    expect(await state.consumeQuotas([item('mf-withheld@m:icloud', 3, 5)])).toEqual({ allowed: true, used: [3] });
    expect(await state.consumeQuotas(keys.map((k) => item(k, 0, null)))).toEqual({ allowed: true, used: [0, 0, 3, 0] });
    expect(await state.consumeQuotas([item('mf-withheld@m:icloud', 0, 2)])).toEqual({ allowed: false, index: 0, used: 3, limit: 2 });
    expect(await state.consumeQuotas([item('mf-test@g', 4, 4)])).toEqual({ allowed: true, used: [4] });
    expect(await state.consumeQuotas([item('mf-test@g', 1, 4)])).toEqual({ allowed: false, index: 0, used: 4, limit: 4 });
  });

  it('a key shared with consumeQuota and countQuota is one counter, and the window is the UTC day', async () => {
    const { state, clock } = await make();
    clock.set(Date.UTC(2026, 10, 11, 23, 59, 59, 999));
    expect(await state.consumeQuota('mf-classify@m:m365', 2, 2, 'utc-day')).toEqual({ allowed: true, used: 2, limit: 2 });
    expect(await state.countQuota('mf-classify@m:m365', 0)).toEqual({ used: 2 });
    expect((await state.consumeQuotas([item('mf-classify@m:m365', 1, 2)])).allowed).toBe(false);
    clock.advance(1);
    expect(await state.consumeQuotas([item('mf-classify@m:m365', 1, 2)])).toEqual({ allowed: true, used: [1] });
    clock.advance(DAY - 1);
    expect(await state.countQuota('mf-classify@m:m365', 0)).toEqual({ used: 1 });
  });

  it('refuses every other mf- spelling and the minute window, and writes nothing', async () => {
    const s = await make();
    const { state } = s;
    for (const k of ['mf-classify@a:x', 'mf-classify@m:', 'mf-classify@m:A', 'mf-classify@m:a', 'mf-withheld@g', 'mf-test@m:ab', 'mf-unknown@g', 'mf-minute@g', 'mf-classify']) {
      await expectInvalid(state.consumeQuotas([item(k, 1, 5)]));
      await expectInvalid(state.countQuota(k as QuotaItem['key'], 1));
      for (const w of ['utc-day', 'minute'] as const) await expectInvalid(state.consumeQuota(k as never, 1, 5, w));
    }
    // the minute window is refused for the four good forms (an mf- key is per UTC day only)
    for (const k of ['mf-classify@g', 'mf-test@g', 'mf-classify@m:m365', 'mf-withheld@m:m365']) await expectInvalid(state.consumeQuota(k as never, 1, 5, 'minute'));
    if (s.impl === 'real') expect(await sql(s, `SELECT key FROM quotas WHERE key LIKE 'mf-%'`)).toEqual([]);
    expect(await state.consumeQuotas([item('mf-classify@g', 0, 5)])).toEqual({ allowed: true, used: [0] });
  });
});
