// Owner sessions (SEC-9): stored by token hash only, with the CSRF hash and an expiry.
import { describe, expect, it } from 'vitest';
import { LIMITS } from '../../../src/core/limits';
import { describeBoth, expectInvalid, makeReal, sql } from './helpers';

describeBoth('owner session (SEC-9)', (make) => {
  it('creates, reads and deletes a session', async () => {
    const { state, clock } = await make();
    await state.createSession('tok-hash', 'csrf-hash', LIMITS.sessionTtlSec);
    expect(await state.getSession('tok-hash')).toEqual({ csrfHash: 'csrf-hash', expiresAt: clock.now() + 600_000 });
    expect(await state.getSession('other')).toBeNull();
    await state.deleteSession('tok-hash');
    expect(await state.getSession('tok-hash')).toBeNull();
    await state.deleteSession('tok-hash');   // idempotent
  });

  it('expires at its TTL', async () => {
    const { state, clock } = await make();
    await state.createSession('tok-hash', 'csrf-hash', 600);
    clock.advance(599_999);
    expect(await state.getSession('tok-hash')).not.toBeNull();
    clock.advance(1);
    expect(await state.getSession('tok-hash')).toBeNull();
    clock.set(clock.now() - 10_000);   // an expired session read is deleted, not merely hidden
    expect(await state.getSession('tok-hash')).toBeNull();
  });

  it('re-creating a token hash replaces the CSRF hash and the expiry', async () => {
    const { state, clock } = await make();
    await state.createSession('t', 'c1', 600);
    clock.advance(1000);
    await state.createSession('t', 'c2', 60);
    expect(await state.getSession('t')).toEqual({ csrfHash: 'c2', expiresAt: clock.now() + 60_000 });
  });

  it('validates arguments', async () => {
    const { state } = await make();
    await expectInvalid(state.createSession('', 'c', 600));
    await expectInvalid(state.createSession('t', '', 600));
    await expectInvalid(state.createSession('t'.repeat(513), 'c', 600));
    await expectInvalid(state.createSession('t', 'c', 0));
    await expectInvalid(state.createSession('t', 'c', 1.5));
    await expectInvalid(state.getSession(''));
    await expectInvalid(state.deleteSession(''));
    expect(await state.getSession('t')).toBeNull();
  });
});

describe('owner session (real object only)', () => {
  it('stores only the two hashes and the expiry', async () => {
    const s = await makeReal();
    await s.state.createSession('tok-hash', 'csrf-hash', 600);
    expect(await sql(s, 'SELECT * FROM sessions')).toEqual([{ token_hash: 'tok-hash', csrf_hash: 'csrf-hash', expires_at: s.clock.now() + 600_000 }]);
  });
});
