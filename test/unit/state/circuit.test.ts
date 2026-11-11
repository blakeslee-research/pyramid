// Circuit breaker (SEC-15): 3 consecutive Apple auth failures open it; it closes on owner reset, on a
// credential-fingerprint change, or on an `ok` (fake contract). A new fingerprint restarts the count.
import { evictDurableObject } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import type { AppleService } from '../../../src/core/state';
import { describeBoth, expectInvalid, makeReal, MIN } from './helpers';

const CLOSED = { open: false, consecutiveFailures: 0, openedAt: null };

describeBoth('circuit breaker (SEC-15)', (make) => {
  it('opens on the third consecutive failure, across services', async () => {
    const { state, clock } = await make();
    expect(await state.noteAppleAuth('imap', 'failed', 'fp-1')).toEqual({ open: false, consecutiveFailures: 1, openedAt: null });
    expect(await state.noteAppleAuth('smtp', 'failed', 'fp-1')).toEqual({ open: false, consecutiveFailures: 2, openedAt: null });
    const opened = clock.now();
    expect(await state.noteAppleAuth('caldav', 'failed', 'fp-1')).toEqual({ open: true, consecutiveFailures: 3, openedAt: opened });
    clock.advance(MIN);
    expect(await state.noteAppleAuth('carddav', 'failed', 'fp-1')).toEqual({ open: true, consecutiveFailures: 4, openedAt: opened });
    expect((await state.getControl()).circuit).toEqual({ open: true, consecutiveFailures: 4, openedAt: opened });
  });

  it('an ok resets the count (and closes the circuit)', async () => {
    const { state } = await make();
    await state.noteAppleAuth('imap', 'failed', 'fp');
    await state.noteAppleAuth('imap', 'failed', 'fp');
    expect(await state.noteAppleAuth('imap', 'ok', 'fp')).toEqual(CLOSED);
    expect((await state.noteAppleAuth('imap', 'failed', 'fp')).consecutiveFailures).toBe(1);
    await state.noteAppleAuth('imap', 'failed', 'fp');
    expect((await state.noteAppleAuth('imap', 'failed', 'fp')).open).toBe(true);
    expect(await state.noteAppleAuth('smtp', 'ok', 'fp')).toEqual(CLOSED);
  });

  it('checkCircuit keeps it open for the same fingerprint and closes it for a new one', async () => {
    const { state, clock } = await make();
    for (let i = 0; i < 3; i++) await state.noteAppleAuth('imap', 'failed', 'fp-old');
    expect(await state.checkCircuit('fp-old')).toEqual({ open: true, consecutiveFailures: 3, openedAt: clock.now() });
    expect(await state.checkCircuit('fp-new')).toEqual(CLOSED);
    expect((await state.getControl()).circuit).toEqual(CLOSED);
    // The new fingerprint is now the stored one: three failures with it open the circuit again.
    for (let i = 0; i < 2; i++) await state.noteAppleAuth('imap', 'failed', 'fp-new');
    expect(await state.checkCircuit('fp-new')).toMatchObject({ open: false, consecutiveFailures: 2 });
    expect((await state.noteAppleAuth('imap', 'failed', 'fp-new')).open).toBe(true);
  });

  it('checkCircuit on a closed circuit changes nothing', async () => {
    const { state } = await make();
    await state.noteAppleAuth('imap', 'failed', 'fp');
    expect(await state.checkCircuit('other')).toEqual({ open: false, consecutiveFailures: 1, openedAt: null });
    expect((await state.noteAppleAuth('imap', 'failed', 'fp')).consecutiveFailures).toBe(2);
  });

  it('a new fingerprint restarts the failure count', async () => {
    const { state } = await make();
    await state.noteAppleAuth('imap', 'failed', 'fp-a');
    await state.noteAppleAuth('imap', 'failed', 'fp-a');
    expect(await state.noteAppleAuth('imap', 'failed', 'fp-b')).toEqual({ open: false, consecutiveFailures: 1, openedAt: null });
  });

  it('resetCircuit closes it', async () => {
    const { state } = await make();
    for (let i = 0; i < 3; i++) await state.noteAppleAuth('smtp', 'failed', 'fp');
    await state.resetCircuit();
    expect(await state.checkCircuit('fp')).toEqual(CLOSED);
    expect((await state.noteAppleAuth('smtp', 'failed', 'fp')).consecutiveFailures).toBe(1);
  });

  it('concurrent failures are counted exactly', async () => {
    const { state } = await make();
    const r = await Promise.all(Array.from({ length: 5 }, () => state.noteAppleAuth('imap', 'failed', 'fp')));
    expect(r.map((x) => x.consecutiveFailures).sort()).toEqual([1, 2, 3, 4, 5]);
    expect((await state.getControl()).circuit).toMatchObject({ open: true, consecutiveFailures: 5 });
  });

  it('validates arguments', async () => {
    const { state } = await make();
    await expectInvalid(state.noteAppleAuth('pop3' as AppleService, 'failed', 'fp'));
    await expectInvalid(state.noteAppleAuth('imap', 'maybe' as 'ok', 'fp'));
    await expectInvalid(state.noteAppleAuth('imap', 'failed', ''));
    await expectInvalid(state.noteAppleAuth('imap', 'failed', 'f'.repeat(513)));
    await expectInvalid(state.checkCircuit(''));
    expect((await state.getControl()).circuit).toEqual(CLOSED);
  });
});

describe('circuit breaker (real object only)', () => {
  it('an open circuit survives eviction', async () => {
    const s = await makeReal();
    for (let i = 0; i < 3; i++) await s.state.noteAppleAuth('imap', 'failed', 'fp');
    await evictDurableObject(s.stub!);
    expect((await s.state.checkCircuit('fp')).open).toBe(true);
  });
});
