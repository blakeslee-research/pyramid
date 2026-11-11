// Per-IP lockouts (SEC-7): passkey 5 failures / 15 min → 15 min; setup 5 / 60 min → 60 min. These are per ipKey.
// The one budget shared by all addresses is 'setup-global' (review R-6): 50 failed setup-token attempts / 60 min →
// 60 min, keyed by the configured setup token (auth/setup.ts), so a new token starts with a fresh budget.
import { expect, it } from 'vitest';
import type { BridgeStateApi, LockoutScope } from '../../../src/core/state';
import { describeBoth, expectInvalid, MIN } from './helpers';

async function fail(state: BridgeStateApi, scope: LockoutScope, ipKey: string, n: number): Promise<void> {
  for (let i = 0; i < n; i++) await state.recordFailure(scope, ipKey);
}

describeBoth('lockout (SEC-7)', (make) => {
  it('a fresh ipKey is not locked', async () => {
    const { state } = await make();
    expect(await state.lockoutStatus('passkey', 'ip-a')).toEqual({ locked: false, retryAfterSec: 0, failures: 0 });
  });

  it('passkey: the 5th failure within 15 min locks that ipKey for 15 min', async () => {
    const { state, clock } = await make();
    for (let i = 1; i <= 4; i++) {
      expect(await state.recordFailure('passkey', 'ip-a')).toEqual({ locked: false, retryAfterSec: 0, failures: i });
      clock.advance(MIN);
    }
    expect(await state.recordFailure('passkey', 'ip-a')).toEqual({ locked: true, retryAfterSec: 900, failures: 5 });
    clock.advance(5 * MIN + 500);
    expect(await state.lockoutStatus('passkey', 'ip-a')).toEqual({ locked: true, retryAfterSec: 600, failures: 5 });
    clock.advance(10 * MIN - 500);
    expect(await state.lockoutStatus('passkey', 'ip-a')).toEqual({ locked: false, retryAfterSec: 0, failures: 0 });
  });

  it('setup: 5 failures within 60 min lock for 60 min', async () => {
    const { state, clock } = await make();
    for (let i = 0; i < 4; i++) {
      await state.recordFailure('setup', 'ip-a');
      clock.advance(14 * MIN);
    }
    const s = await state.recordFailure('setup', 'ip-a');
    expect(s).toEqual({ locked: true, retryAfterSec: 3600, failures: 5 });
    clock.advance(60 * MIN - 1);
    expect((await state.lockoutStatus('setup', 'ip-a')).locked).toBe(true);
    clock.advance(1);
    expect(await state.lockoutStatus('setup', 'ip-a')).toEqual({ locked: false, retryAfterSec: 0, failures: 0 });
  });

  it('failures outside the window do not count', async () => {
    const { state, clock } = await make();
    await fail(state, 'passkey', 'ip-a', 4);
    clock.advance(15 * MIN);
    expect(await state.recordFailure('passkey', 'ip-a')).toEqual({ locked: false, retryAfterSec: 0, failures: 1 });
    // Setup's window is an hour: four failures 59 minutes ago still count.
    await fail(state, 'setup', 'ip-a', 4);
    clock.advance(59 * MIN);
    expect((await state.recordFailure('setup', 'ip-a')).locked).toBe(true);
  });

  it('stays locked while further failures arrive; the lock is not extended', async () => {
    const { state, clock } = await make();
    await fail(state, 'passkey', 'ip-a', 5);
    clock.advance(10 * MIN);
    expect(await state.recordFailure('passkey', 'ip-a')).toEqual({ locked: true, retryAfterSec: 300, failures: 6 });
    clock.advance(5 * MIN);
    // Expiry clears the whole entry, including failures recorded while locked.
    expect(await state.lockoutStatus('passkey', 'ip-a')).toEqual({ locked: false, retryAfterSec: 0, failures: 0 });
  });

  it('other ipKeys and the other scope are unaffected (no global lockout)', async () => {
    const { state } = await make();
    for (const ip of ['ip-1', 'ip-2', 'ip-3']) await fail(state, 'passkey', ip, 5);
    await fail(state, 'setup', 'ip-4', 5);
    for (const ip of ['ip-1', 'ip-2', 'ip-3']) expect((await state.lockoutStatus('passkey', ip)).locked).toBe(true);
    expect(await state.lockoutStatus('passkey', 'ip-owner')).toEqual({ locked: false, retryAfterSec: 0, failures: 0 });
    expect(await state.lockoutStatus('setup', 'ip-1')).toEqual({ locked: false, retryAfterSec: 0, failures: 0 });
    expect(await state.lockoutStatus('passkey', 'ip-4')).toEqual({ locked: false, retryAfterSec: 0, failures: 0 });
  });

  it('clearFailures resets the ipKey (also a live lock)', async () => {
    const { state } = await make();
    await fail(state, 'passkey', 'ip-a', 5);
    await fail(state, 'passkey', 'ip-b', 2);
    await state.clearFailures('passkey', 'ip-a');
    expect(await state.lockoutStatus('passkey', 'ip-a')).toEqual({ locked: false, retryAfterSec: 0, failures: 0 });
    expect((await state.lockoutStatus('passkey', 'ip-b')).failures).toBe(2);
  });

  it('concurrent failures are all counted and lock exactly at the threshold', async () => {
    const { state } = await make();
    const results = await Promise.all(Array.from({ length: 8 }, () => state.recordFailure('passkey', 'ip-a')));
    expect(results.map((r) => r.failures).sort((a, b) => a - b)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    expect(results.filter((r) => r.locked).length).toBe(4);
    expect(await state.lockoutStatus('passkey', 'ip-a')).toEqual({ locked: true, retryAfterSec: 900, failures: 8 });
  });

  it('setup-global: the 50th failure within 60 min locks that key for 60 min; other keys and scopes are unaffected', async () => {
    const { state, clock } = await make();
    for (let i = 1; i < 50; i++) {
      expect((await state.recordFailure('setup-global', 'token:a')).locked).toBe(false);
      if (i % 10 === 0) clock.advance(MIN);
    }
    expect(await state.recordFailure('setup-global', 'token:a')).toEqual({ locked: true, retryAfterSec: 3600, failures: 50 });
    expect((await state.lockoutStatus('setup-global', 'token:b')).locked).toBe(false);   // a new setup token: fresh budget
    expect((await state.lockoutStatus('setup', 'token:a')).locked).toBe(false);
    clock.advance(60 * MIN - 1);
    expect((await state.lockoutStatus('setup-global', 'token:a')).locked).toBe(true);
    clock.advance(1);
    expect(await state.lockoutStatus('setup-global', 'token:a')).toEqual({ locked: false, retryAfterSec: 0, failures: 0 });
  });

  it('setup-global: failures older than 60 min do not count', async () => {
    const { state, clock } = await make();
    await fail(state, 'setup-global', 'token:a', 49);
    clock.advance(60 * MIN);
    expect(await state.recordFailure('setup-global', 'token:a')).toEqual({ locked: false, retryAfterSec: 0, failures: 1 });
  });

  it('validates arguments', async () => {
    const { state } = await make();
    await expectInvalid(state.lockoutStatus('global' as LockoutScope, 'ip'));
    await expectInvalid(state.recordFailure('passkey', ''));
    await expectInvalid(state.recordFailure('passkey', 'x'.repeat(513)));
    await expectInvalid(state.clearFailures('setup', 1 as unknown as string));
    expect((await state.lockoutStatus('passkey', 'x'.repeat(512))).failures).toBe(0);
  });
});
