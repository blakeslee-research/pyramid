// WebAuthn challenges: single use, bound to purpose and bind, ≤ TTL old (SEC-6); bounded storage (SEC-49): ≤ 10 live
// per ipKey (that ipKey's oldest is evicted) and ≤ 10,000 in total, where a new challenge is refused instead of
// evicting anybody else's live one (review R-3). Since the review only authenticated callers store challenges
// (login and consent challenges are stateless, see auth/passkey.ts), but the store itself must not be evictable.
import { describe, expect, it } from 'vitest';
import type { ChallengePurpose } from '../../../src/core/state';
import { count, describeBoth, expectExactlyTrue, expectInvalid, makeReal } from './helpers';

describeBoth('challenge (SEC-6)', (make) => {
  it('is single use', async () => {
    const { state } = await make();
    await state.putChallenge('consent', 'ch-1', 'bind-1', 300, 'ip');
    expect(await state.takeChallenge('consent', 'ch-1', 'bind-1')).toBe(true);
    expect(await state.takeChallenge('consent', 'ch-1', 'bind-1')).toBe(false);
  });

  it('an unknown challenge is refused', async () => {
    const { state } = await make();
    expect(await state.takeChallenge('login', 'never-issued', 'b')).toBe(false);
  });

  it('a purpose mismatch is refused and still consumes the challenge', async () => {
    const { state } = await make();
    await state.putChallenge('login', 'ch-1', 'b', 300, 'ip');
    expect(await state.takeChallenge('consent', 'ch-1', 'b')).toBe(false);
    expect(await state.takeChallenge('login', 'ch-1', 'b')).toBe(false);
  });

  it('a bind mismatch is refused and still consumes the challenge', async () => {
    const { state } = await make();
    await state.putChallenge('consent', 'ch-1', 'sha-of-handle-1', 300, 'ip');
    expect(await state.takeChallenge('consent', 'ch-1', 'sha-of-handle-2')).toBe(false);
    expect(await state.takeChallenge('consent', 'ch-1', 'sha-of-handle-1')).toBe(false);
  });

  it('expires after its TTL', async () => {
    const { state, clock } = await make();
    await state.putChallenge('register', 'ch-1', 'b', 300, 'ip');
    await state.putChallenge('register', 'ch-2', 'b', 300, 'ip');
    clock.advance(299_999);
    expect(await state.takeChallenge('register', 'ch-1', 'b')).toBe(true);
    clock.advance(1);
    expect(await state.takeChallenge('register', 'ch-2', 'b')).toBe(false);
  });

  it('re-putting the same challenge value replaces the old entry', async () => {
    const { state } = await make();
    await state.putChallenge('login', 'ch-1', 'b1', 300, 'ip');
    await state.putChallenge('add-passkey', 'ch-1', 'b2', 300, 'ip');
    expect(await state.takeChallenge('add-passkey', 'ch-1', 'b2')).toBe(true);
    expect(await state.takeChallenge('login', 'ch-1', 'b1')).toBe(false);
  });

  it('concurrent takes: exactly one succeeds', async () => {
    const { state } = await make();
    await state.putChallenge('consent', 'ch-race', 'b', 300, 'ip');
    const results = await Promise.all(Array.from({ length: 12 }, () => state.takeChallenge('consent', 'ch-race', 'b')));
    expectExactlyTrue(results, 1);
  });

  it('validates arguments', async () => {
    const { state } = await make();
    await expectInvalid(state.putChallenge('other' as ChallengePurpose, 'c', 'b', 300, 'ip'));
    await expectInvalid(state.putChallenge('login', '', 'b', 300, 'ip'));
    await expectInvalid(state.putChallenge('login', 'c'.repeat(513), 'b', 300, 'ip'));
    await expectInvalid(state.putChallenge('login', 'c', '', 300, 'ip'));
    await expectInvalid(state.putChallenge('login', 'c', 'b', 0, 'ip'));
    await expectInvalid(state.putChallenge('login', 'c', 'b', 1.5, 'ip'));
    await expectInvalid(state.putChallenge('login', 'c', 'b', 300, ''));
    await expectInvalid(state.takeChallenge('other' as ChallengePurpose, 'c', 'b'));
    await expectInvalid(state.takeChallenge('login', 'c', 'b'.repeat(513)));
    await state.putChallenge('login', 'c'.repeat(512), 'b'.repeat(512), 300, 'i'.repeat(512));
    expect(await state.takeChallenge('login', 'c'.repeat(512), 'b'.repeat(512))).toBe(true);
  });
});

describeBoth('challenge storage bounds (SEC-49)', (make) => {
  it('keeps at most 10 live challenges per ipKey, evicting the oldest', async () => {
    const { state } = await make();
    for (let i = 0; i < 12; i++) await state.putChallenge('login', `a-${i}`, 'b', 300, 'ip-attacker');
    await state.putChallenge('login', 'owner', 'b', 300, 'ip-owner');
    expect(await state.takeChallenge('login', 'a-0', 'b')).toBe(false);
    expect(await state.takeChallenge('login', 'a-1', 'b')).toBe(false);
    for (let i = 2; i < 12; i++) expect(await state.takeChallenge('login', `a-${i}`, 'b')).toBe(true);
    expect(await state.takeChallenge('login', 'owner', 'b')).toBe(true);
  });

  it('expired challenges do not count toward the per-ipKey limit', async () => {
    const { state, clock } = await make();
    for (let i = 0; i < 10; i++) await state.putChallenge('login', `old-${i}`, 'b', 10, 'ip');
    clock.advance(10_000);
    for (let i = 0; i < 10; i++) await state.putChallenge('login', `new-${i}`, 'b', 300, 'ip');
    for (let i = 0; i < 10; i++) expect(await state.takeChallenge('login', `new-${i}`, 'b')).toBe(true);
  });

  // Replaces "keeps at most 5000 in total, evicting the oldest overall", which encoded the R-3 vulnerability: a
  // flood from many ipKeys evicted the owner's live challenge.
  it('never evicts another ipKey’s live challenge: at 10,000 in total a new one is refused and nothing is lost', async () => {
    const s = await make();
    await s.state.putChallenge('add-passkey', 'owner-live', 'b', 300, 'ip-owner');   // the oldest of all
    await s.direct(async (api) => {
      for (let ip = 0; ip < 999; ip++) {
        for (let j = 0; j < 10; j++) await api.putChallenge('login', `c-${ip}-${j}`, 'b', 300, `ip-${ip}`);
      }
      for (let j = 0; j < 9; j++) await api.putChallenge('login', `last-${j}`, 'b', 300, 'ip-last');
    });
    // 1 + 9,990 + 9 = 10,000: full. A newcomer is refused with a plain Error ...
    const refused = await s.state.putChallenge('consent', 'newcomer', 'b', 300, 'ip-new').then(() => null, (e: unknown) => e);
    expect(refused).toBeInstanceOf(Error);
    expect((refused as Error).message).toMatch(/challenge store full/);
    expect(await s.state.takeChallenge('consent', 'newcomer', 'b')).toBe(false);
    // ... while a caller at its own per-ipKey limit still rotates its own challenges (its oldest makes room) ...
    await s.state.putChallenge('login', 'c-5-new', 'b', 300, 'ip-5');
    expect(await s.state.takeChallenge('login', 'c-5-0', 'b')).toBe(false);
    expect(await s.state.takeChallenge('login', 'c-5-new', 'b')).toBe(true);
    // ... and nothing of anybody else was evicted: the owner's (oldest) challenge and the flood's are all live.
    expect(await s.state.takeChallenge('add-passkey', 'owner-live', 'b')).toBe(true);
    expect(await s.state.takeChallenge('login', 'c-0-0', 'b')).toBe(true);
    expect(await s.state.takeChallenge('login', 'c-998-9', 'b')).toBe(true);
    // Room again: the newcomer fits now.
    await s.state.putChallenge('consent', 'newcomer', 'b', 300, 'ip-new');
    expect(await s.state.takeChallenge('consent', 'newcomer', 'b')).toBe(true);
  });

  it('expired challenges free room in a full store', async () => {
    const s = await make();
    await s.direct(async (api) => {
      for (let ip = 0; ip < 1000; ip++) {
        for (let j = 0; j < 10; j++) await api.putChallenge('login', `c-${ip}-${j}`, 'b', 10, `ip-${ip}`);
      }
    });
    // (.then(…, e => e) rather than expect(…).rejects: the latter leaves the RPC stub's promise flagged unhandled.)
    const refused = await s.state.putChallenge('login', 'late', 'b', 300, 'ip-late').then(() => null, (e: unknown) => e);
    expect((refused as Error | null)?.message).toMatch(/challenge store full/);
    s.clock.advance(10_000);
    await s.state.putChallenge('login', 'late', 'b', 300, 'ip-late');
    expect(await s.state.takeChallenge('login', 'late', 'b')).toBe(true);
  });
});

describe('challenge storage (real object only)', () => {
  it('row count never exceeds the bounds and expired rows are pruned on put', async () => {
    const s = await makeReal();
    for (let i = 0; i < 15; i++) await s.state.putChallenge('login', `x-${i}`, 'b', 5, 'ip');
    expect(await count(s, 'challenges')).toBe(10);
    s.clock.advance(5000);
    await s.state.putChallenge('login', 'y', 'b', 5, 'ip-2');
    expect(await count(s, 'challenges')).toBe(1);
  });
});
