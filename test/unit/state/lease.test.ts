// Leases (SEC-39): at most `max` live holders per kind; released in `finally`; expire after their TTL.
import { describe, expect, it } from 'vitest';
import { LIMITS } from '../../../src/core/limits';
import type { LeaseKind } from '../../../src/core/state';
import { describeBoth, expectInvalid, makeReal } from './helpers';

const TTL = LIMITS.imapLeaseTtlMs;

describeBoth('lease (SEC-39)', (make) => {
  it('grants up to max holders, then reports when the soonest expires', async () => {
    const { state, clock } = await make();
    expect(await state.acquireLease('imap', 'h1', TTL, 2)).toEqual({ granted: true });
    clock.advance(10_000);
    expect(await state.acquireLease('imap', 'h2', TTL, 2)).toEqual({ granted: true });
    clock.advance(5_000);
    expect(await state.acquireLease('imap', 'h3', TTL, 2)).toEqual({ granted: false, retryAfterMs: TTL - 15_000 });
  });

  it('release frees a slot; releasing an unknown holder is a no-op', async () => {
    const { state } = await make();
    await state.acquireLease('imap', 'h1', TTL, 1);
    await state.releaseLease('imap', 'nobody');
    expect((await state.acquireLease('imap', 'h2', TTL, 1)).granted).toBe(false);
    await state.releaseLease('imap', 'h1');
    expect(await state.acquireLease('imap', 'h2', TTL, 1)).toEqual({ granted: true });
  });

  it('an expired lease is reclaimed', async () => {
    const { state, clock } = await make();
    await state.acquireLease('smtp', 'crashed', TTL, 1);
    clock.advance(TTL - 1);
    expect(await state.acquireLease('smtp', 'next', TTL, 1)).toEqual({ granted: false, retryAfterMs: 1 });
    clock.advance(1);
    expect(await state.acquireLease('smtp', 'next', TTL, 1)).toEqual({ granted: true });
  });

  it('the same holder re-acquiring at the limit refreshes its lease', async () => {
    const { state, clock } = await make();
    await state.acquireLease('imap', 'h1', TTL, 1);
    clock.advance(TTL - 1000);
    expect(await state.acquireLease('imap', 'h1', TTL, 1)).toEqual({ granted: true });
    clock.advance(2000);
    expect(await state.acquireLease('imap', 'h2', TTL, 1)).toEqual({ granted: false, retryAfterMs: TTL - 2000 });
  });

  it('kinds are independent', async () => {
    const { state } = await make();
    await state.acquireLease('imap', 'h', TTL, 1);
    expect(await state.acquireLease('smtp', 'h2', TTL, 1)).toEqual({ granted: true });
  });

  it('concurrent acquisitions at the limit: exactly max are granted', async () => {
    const { state } = await make();
    const results = await Promise.all(Array.from({ length: 10 }, (_, i) => state.acquireLease('imap', `h${i}`, TTL, 2)));
    expect(results.filter((r) => r.granted)).toHaveLength(2);
    expect(results.filter((r) => !r.granted).every((r) => !r.granted && r.retryAfterMs === TTL)).toBe(true);
  });

  it('validates arguments', async () => {
    const { state } = await make();
    await expectInvalid(state.acquireLease('pop' as LeaseKind, 'h', TTL, 1));
    await expectInvalid(state.acquireLease('imap', '', TTL, 1));
    await expectInvalid(state.acquireLease('imap', 'h'.repeat(513), TTL, 1));
    await expectInvalid(state.acquireLease('imap', 'h', 0, 1));
    await expectInvalid(state.acquireLease('imap', 'h', TTL, 0));
    await expectInvalid(state.acquireLease('imap', 'h', TTL, 1.5));
    await expectInvalid(state.acquireLease('imap', 'h', -1, 1));
    expect(await state.acquireLease('imap', 'h', TTL, 1)).toEqual({ granted: true });
    // (FakeState only validates `holder` here once a lease of that kind exists; the real object always does.)
    await expectInvalid(state.releaseLease('imap', ''));
    await expectInvalid(state.releaseLease('imap', 'h'.repeat(513)));
  });
});

describe('lease (real object only)', () => {
  it('releaseLease validates the holder even when no lease of that kind exists', async () => {
    const s = await makeReal();
    await expectInvalid(s.state.releaseLease('smtp', ''));
    await expectInvalid(s.state.releaseLease('imap', 'h'.repeat(513)));
    await expectInvalid(s.state.releaseLease('pop' as LeaseKind, 'h'));
  });
});

// D2 (GATEWAY-DESIGN §13.5): per-account lease kinds are their own pools; icloud keeps the bare kinds.
describeBoth('lease: per-account kinds (D2)', (make) => {
  it('imap@x is a separate pool from imap (and from imap@y)', async () => {
    const { state } = await make();
    expect(await state.acquireLease('imap', 'a', TTL, 1)).toEqual({ granted: true });
    expect(await state.acquireLease('imap@m365', 'b', TTL, 1)).toEqual({ granted: true });
    expect(await state.acquireLease('imap@gmail', 'c', TTL, 1)).toEqual({ granted: true });
    expect((await state.acquireLease('imap@m365', 'd', TTL, 1)).granted).toBe(false);
    expect((await state.acquireLease('imap', 'd', TTL, 1)).granted).toBe(false);
    await state.releaseLease('imap@m365', 'b');
    expect(await state.acquireLease('imap@m365', 'd', TTL, 1)).toEqual({ granted: true });
    expect((await state.acquireLease('imap', 'e', TTL, 1)).granted).toBe(false);
    expect(await state.acquireLease('smtp@m365', 'f', TTL, 1)).toEqual({ granted: true });
  });

  it('refuses icloud-suffixed and malformed kinds', async () => {
    const { state } = await make();
    for (const k of ['imap@icloud', 'smtp@icloud', 'imap@', 'imap@x', 'imap@M365', 'caldav@m365', 'imap@a:m365']) {
      await expectInvalid(state.acquireLease(k as LeaseKind, 'h', TTL, 1));
      await expectInvalid(state.releaseLease(k as LeaseKind, 'h'));
    }
  });
});
