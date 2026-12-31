// src/gateway/quotas.ts (D6b; GATEWAY-DESIGN §8.2, §8.4; plan §3, §8 item 7): no cap, or a cap on the account's own scope
// alone → exactly today's single-key call on the account's own key (bare for icloud: today's counters, so the recorded
// golden holds); a shared cap (S5a: global or a tag, even alone) or two or more scopes → ONE consumeQuotas call, all or
// nothing; every capped path fails closed.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import type { BridgeStateApi } from '../../../src/core/state';
import type { CallPolicyCap } from '../../../src/gateway/contract';
import { chargeQuota, quotaAllows, type QuotaPolicy } from '../../../src/gateway/quotas';
import { FakeState } from '../../fakes/fake-state';
import { captureLogger } from '../../fakes/test-deps';

const policy = (...caps: Pick<CallPolicyCap, 'scope' | 'action' | 'limit'>[]): QuotaPolicy => ({ caps });
const cap = (scope: CallPolicyCap['scope'], action: CallPolicyCap['action'], limit: number): Pick<CallPolicyCap, 'scope' | 'action' | 'limit'> => ({ scope, action, limit });

async function rejected(p: Promise<unknown>): Promise<BridgeError> {
  const e = await p.then(() => { throw new Error('expected a rejection'); }, (x: unknown) => x);
  expect(e).toBeInstanceOf(BridgeError);
  return e as BridgeError;
}

const calls = (s: FakeState): string[] => s.calls.map((c) => c.method);

describe('the account\'s own cap or none: today\'s single-key call', () => {
  it('no cap: countQuota on the bare key for icloud, on <action>@a:<account> otherwise; nothing else', async () => {
    const s = new FakeState();
    await chargeQuota(s, policy(cap('global', 'drafts', 5)), 'icloud', 'send', 2);
    expect(s.calls).toEqual([{ method: 'countQuota', args: ['send', 2] }]);
    const t = new FakeState();
    await chargeQuota(t, policy(), 'work', 'deletes', 1);
    expect(t.calls).toEqual([{ method: 'countQuota', args: ['deletes@a:work', 1] }]);
  });

  it('a count failure is best effort: one warn line, no error', async () => {
    const s = new FakeState();
    s.failNext('countQuota');
    const cap1 = captureLogger();
    await chargeQuota(s, policy(), 'icloud', 'send', 1, {}, { log: cap1.log, cid: 'c1' });
    expect(cap1.records()).toEqual([{ level: 'warn', event: 'quota', cid: 'c1', reason: 'send', decision: 'count_failed', errName: 'Error' }]);
  });

  it('a cap on the account\'s own scope: consumeQuota(key, n, cap, utc-day) on the account\'s key; refused → daily_cap_reached{...detail, limit}', async () => {
    const s = new FakeState();
    const p = policy(cap('account:icloud', 'send', 2));
    await chargeQuota(s, p, 'icloud', 'send', 1);
    await chargeQuota(s, p, 'icloud', 'send', 1);
    const log = captureLogger();
    const e = await rejected(chargeQuota(s, p, 'icloud', 'send', 1, { reason: 'daily_send_cap', hint: 'h' }, { log: log.log, cid: 'c2' }));
    expect({ code: e.code, detail: e.detail }).toEqual({ code: 'daily_cap_reached', detail: { reason: 'daily_send_cap', hint: 'h', limit: 2 } });
    expect(s.calls.map((c) => [c.method, ...c.args])).toEqual([
      ['consumeQuota', 'send', 1, 2, 'utc-day'], ['consumeQuota', 'send', 1, 2, 'utc-day'], ['consumeQuota', 'send', 1, 2, 'utc-day'],
    ]);
    expect(s.quotaUsed('send', 'utc-day')).toBe(2);
    expect(log.records()).toEqual([{ level: 'warn', event: 'quota', cid: 'c2', reason: 'send', count: 2 }]);
    const w = new FakeState();
    await chargeQuota(w, policy(cap('account:work', 'send', 9)), 'work', 'send', 1);
    expect(w.calls).toEqual([{ method: 'consumeQuota', args: ['send@a:work', 1, 9, 'utc-day'] }]);
  });

  it('the same scope twice keeps the smaller limit (still one scope)', async () => {
    const s = new FakeState();
    await chargeQuota(s, policy(cap('account:icloud', 'send', 9), cap('account:icloud', 'send', 4)), 'icloud', 'send', 1);
    expect(s.calls).toEqual([{ method: 'consumeQuota', args: ['send', 1, 4, 'utc-day'] }]);
  });

  it('a consume failure fails closed: one error line and internal{state_unavailable}', async () => {
    const s = new FakeState();
    s.failNext('consumeQuota');
    const log = captureLogger();
    const e = await rejected(chargeQuota(s, policy(cap('account:icloud', 'send', 2)), 'icloud', 'send', 1, {}, { log: log.log, cid: 'c3' }));
    expect({ code: e.code, detail: e.detail }).toEqual({ code: 'internal', detail: { reason: 'state_unavailable' } });
    expect(log.records()).toEqual([{ level: 'error', event: 'quota', cid: 'c3', reason: 'send', errName: 'Error' }]);
  });
});

describe('S5a: a shared cap is counted once, for all accounts together', () => {
  it('one global cap of 2 allows 2 calls across accounts, not 2 per account; each account\'s own counter is kept too', async () => {
    const s = new FakeState();
    const p = policy(cap('global', 'send', 2));
    await chargeQuota(s, p, 'icloud', 'send', 1);
    await chargeQuota(s, p, 'work', 'send', 1);
    const e = await rejected(chargeQuota(s, p, 'other', 'send', 1));
    expect({ code: e.code, detail: e.detail }).toEqual({ code: 'daily_cap_reached', detail: { limit: 2 } });
    expect([s.quotaUsed('send@g', 'utc-day'), s.quotaUsed('send', 'utc-day'), s.quotaUsed('send@a:work', 'utc-day'), s.quotaUsed('send@a:other', 'utc-day')])
      .toEqual([2, 1, 1, 0]);
  });

  it('a lone tag cap is shared too; an account cap stays per account', async () => {
    const s = new FakeState();
    await chargeQuota(s, policy(cap('tag:work', 'deletes', 5)), 'work', 'deletes', 1);
    expect(s.calls).toEqual([{ method: 'consumeQuotas', args: [[{ key: 'deletes@t:work', amount: 1, limit: 5 }, { key: 'deletes@a:work', amount: 1, limit: null }]] }]);
    const t = new FakeState();
    await chargeQuota(t, policy(cap('account:work', 'send', 1)), 'work', 'send', 1);
    await chargeQuota(t, policy(cap('account:other', 'send', 1)), 'other', 'send', 1);
    expect(calls(t)).toEqual(['consumeQuota', 'consumeQuota']);
  });
});

describe('two or more scopes: one consumeQuotas call (first caller)', () => {
  it('each capped scope\'s key with its limit, plus the account\'s own key counted; nothing else is called', async () => {
    const s = new FakeState();
    await chargeQuota(s, policy(cap('global', 'send', 10), cap('tag:work', 'send', 3), cap('global', 'drafts', 1)), 'work', 'send', 1);
    expect(s.calls).toEqual([{ method: 'consumeQuotas', args: [[
      { key: 'send@g', amount: 1, limit: 10 }, { key: 'send@t:work', amount: 1, limit: 3 }, { key: 'send@a:work', amount: 1, limit: null },
    ]] }]);
  });

  it('for icloud the account scope is the bare key (today\'s counter), not repeated', async () => {
    const s = new FakeState();
    await chargeQuota(s, policy(cap('global', 'deletes', 10), cap('account:icloud', 'deletes', 4)), 'icloud', 'deletes', 2);
    expect(s.calls).toEqual([{ method: 'consumeQuotas', args: [[{ key: 'deletes@g', amount: 2, limit: 10 }, { key: 'deletes', amount: 2, limit: 4 }]] }]);
    expect(s.quotaUsed('deletes', 'utc-day')).toBe(2);
  });

  it('refused by any scope: daily_cap_reached with that scope\'s limit, and nothing is written', async () => {
    const s = new FakeState();
    const p = policy(cap('global', 'send', 10), cap('tag:personal', 'send', 1));
    await chargeQuota(s, p, 'icloud', 'send', 1);
    const log = captureLogger();
    const e = await rejected(chargeQuota(s, p, 'icloud', 'send', 1, {}, { log: log.log, cid: 'c4' }));
    expect({ code: e.code, detail: e.detail }).toEqual({ code: 'daily_cap_reached', detail: { limit: 1 } });
    expect(s.quotaUsed('send@g', 'utc-day')).toBe(1);
    expect(s.quotaUsed('send', 'utc-day')).toBe(1);
    expect(log.records()).toEqual([{ level: 'warn', event: 'quota', cid: 'c4', reason: 'send@t:personal', count: 1 }]);
    expect(await quotaAllows(s, p, 'icloud', 'send', 1)).toBe(false);
    expect(await quotaAllows(s, policy(cap('global', 'send', 10), cap('tag:personal', 'send', 5)), 'icloud', 'send', 1)).toBe(true);
  });

  it('fails closed: a state failure, or a state without the method (deploy skew), is internal{state_unavailable}', async () => {
    const p = policy(cap('global', 'send', 10), cap('tag:work', 'send', 3));
    const s = new FakeState();
    s.failNext('consumeQuotas');
    expect((await rejected(chargeQuota(s, p, 'work', 'send', 1))).detail).toEqual({ reason: 'state_unavailable' });
    const old = { countQuota: async () => ({ used: 0 }), consumeQuota: async () => ({ allowed: true, used: 0, limit: 0 }) } as unknown as BridgeStateApi;
    expect((await rejected(chargeQuota(old, p, 'work', 'send', 1))).detail).toEqual({ reason: 'state_unavailable' });
  });
});

describe('the single counter: today\'s failure surfacing per category (surface)', () => {
  const failing = (e: unknown): BridgeStateApi => ({ consumeQuota: async () => { throw e; } }) as unknown as BridgeStateApi;
  const p = policy(cap('account:icloud', 'deletes', 3));
  it('calendar: a BridgeError passes unchanged, anything else is the bare internal error; no line', async () => {
    const log = captureLogger();
    const typed = new BridgeError('upstream_unavailable', { reason: 'x' });
    const a = await chargeQuota(failing(typed), p, 'icloud', 'deletes', 1, {}, { log: log.log, cid: 'c', surface: 'calendar' }).catch((x: unknown) => x);
    expect(a).toBe(typed);
    const b = await rejected(chargeQuota(failing(new TypeError('t')), p, 'icloud', 'deletes', 1, {}, { log: log.log, cid: 'c', surface: 'calendar' }));
    expect({ code: b.code, detail: b.detail }).toEqual({ code: 'internal', detail: {} });
    expect(log.records()).toEqual([]);
  });
  it('contacts: whatever the state threw propagates unchanged; no line', async () => {
    const log = captureLogger();
    const raw = new TypeError('raw');
    const a = await chargeQuota(failing(raw), p, 'icloud', 'deletes', 1, {}, { log: log.log, cid: 'c', surface: 'contacts' }).catch((x: unknown) => x);
    expect(a).toBe(raw);
    expect(log.records()).toEqual([]);
  });
  it('several scopes still fail closed with internal{state_unavailable} whatever the surface', async () => {
    const s = new FakeState();
    s.failNext('consumeQuotas');
    const e = await rejected(chargeQuota(s, policy(cap('global', 'deletes', 9), cap('tag:x', 'deletes', 3)), 'icloud', 'deletes', 1, {},
      { log: captureLogger().log, cid: 'c', surface: 'contacts' }));
    expect(e.detail).toEqual({ reason: 'state_unavailable' });
  });
});

describe('arguments', () => {
  it('a malformed action, amount, account or policy is internal, before any storage call', async () => {
    const s = new FakeState();
    const bad: [unknown, unknown, unknown, unknown][] = [
      [policy(), 'icloud', 'imap-logins', 1], [policy(), 'icloud', 'send', 0], [policy(), 'icloud', 'send', 1.5], [policy(), 'Bad Account', 'send', 1],
      [null, 'icloud', 'send', 1], [{ caps: 'x' }, 'icloud', 'send', 1], [policy(cap('global', 'send', -1)), 'icloud', 'send', 1],
    ];
    for (const [p, a, act, n] of bad) {
      const e = await rejected(chargeQuota(s, p as QuotaPolicy, a as string, act as 'send', n as number));
      expect(e.code).toBe('internal');
    }
    expect(calls(s)).toEqual([]);
  });

  it('quotaAllows: true when counted or allowed', async () => {
    const s = new FakeState();
    expect(await quotaAllows(s, policy(), 'icloud', 'send', 1)).toBe(true);
    // A fresh state: the uncapped count above already used today's `send` counter.
    const t = new FakeState();
    expect(await quotaAllows(t, policy(cap('account:icloud', 'send', 1)), 'icloud', 'send', 1)).toBe(true);
    expect(await quotaAllows(t, policy(cap('account:icloud', 'send', 1)), 'icloud', 'send', 1)).toBe(false);
  });
});
