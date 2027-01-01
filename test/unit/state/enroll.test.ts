// Enrollment and credentials (SEC-8): setup consumes its hash once, replaces every credential, deletes
// every owner session, disarms connect and advances grantsNotBefore in one transaction; of two concurrent setups
// exactly one wins.
import { describe, expect, it } from 'vitest';
import type { EnrollInput, StoredCredential } from '../../../src/core/state';
import { credential, describeBoth, expectInvalid, makeReal, MIN, sql } from './helpers';

const setup = (setupHash: string, c: StoredCredential): EnrollInput => ({ mode: 'setup', setupHash, credential: c });
const add = (c: StoredCredential): EnrollInput => ({ mode: 'add', credential: c });

describeBoth('enrollment (SEC-8)', (make) => {
  it('getEnrollment creates a stable 32-byte webauthnUserId on first call', async () => {
    const { state } = await make();
    const a = await state.getEnrollment();
    expect(a.webauthnUserId).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(a).toMatchObject({ hasCredentials: false, consumedSetupHash: null });
    expect((await state.getEnrollment()).webauthnUserId).toBe(a.webauthnUserId);
  });

  it('setup enrolls, consumes the hash, and round-trips the credential exactly', async () => {
    const { state } = await make();
    const c = credential({ publicKey: new Uint8Array([1, 2, 3, 250, 0, 7]), transports: ['usb'], counter: 3, lastUsedAt: 5 });
    expect(await state.enrollCredential(setup('hash-1', c))).toEqual({ ok: true, replaced: 0 });
    const list = await state.listCredentials();
    expect(list).toHaveLength(1);
    expect(list[0]).toEqual(c);
    expect(list[0]!.publicKey).toBeInstanceOf(Uint8Array);
    expect([...list[0]!.publicKey]).toEqual([1, 2, 3, 250, 0, 7]);
    expect(await state.getEnrollment()).toMatchObject({ hasCredentials: true, consumedSetupHash: 'hash-1' });
  });

  it('the same setup hash cannot be used twice', async () => {
    const { state } = await make();
    const c1 = credential();
    await state.enrollCredential(setup('hash-1', c1));
    expect(await state.enrollCredential(setup('hash-1', credential()))).toEqual({ ok: false, reason: 'setup_consumed' });
    expect((await state.listCredentials()).map((c) => c.id)).toEqual([c1.id]);
  });

  it('a new setup hash replaces all credentials, deletes every session and disarms connect', async () => {
    const { state, clock } = await make();
    await state.enrollCredential(setup('hash-1', credential()));
    await state.enrollCredential(add(credential()));
    await state.enrollCredential(add(credential()));
    await state.createSession('tok-1', 'csrf-1', 600);
    await state.createSession('tok-2', 'csrf-2', 600);
    await state.armConnect(clock.now() + 5 * MIN);
    const fresh = credential();
    expect(await state.enrollCredential(setup('hash-2', fresh))).toEqual({ ok: true, replaced: 3 });
    expect((await state.listCredentials()).map((c) => c.id)).toEqual([fresh.id]);
    expect(await state.getSession('tok-1')).toBeNull();
    expect(await state.getSession('tok-2')).toBeNull();
    expect(await state.getControl()).toMatchObject({ connectArmedUntil: null, hasCredentials: true });
    expect((await state.takeConnectArmForGrant()).armed).toBe(false);
    expect((await state.getEnrollment()).consumedSetupHash).toBe('hash-2');
  });

  it('setup (first enrollment and recovery) invalidates every earlier grant in the same transaction (P-2); add does not', async () => {
    const { state, clock } = await make();
    await state.armConnect(clock.now() + 5 * MIN);
    const issued = await state.takeConnectArmForGrant();
    if (!issued.armed) throw new Error('expected a stamp');
    await state.enrollCredential(setup('hash-1', credential()));
    const epoch = (await state.getControl()).grantsNotBefore ?? 0;
    expect(epoch).toBeGreaterThan(issued.grantedAt);
    await state.enrollCredential(add(credential()));
    expect((await state.getControl()).grantsNotBefore).toBe(epoch);
    // A refused setup (consumed hash) changes nothing.
    expect(await state.enrollCredential(setup('hash-1', credential()))).toEqual({ ok: false, reason: 'setup_consumed' });
    expect((await state.getControl()).grantsNotBefore).toBe(epoch);
    // A grant approved after the enrollment is valid.
    await state.armConnect(clock.now() + 5 * MIN);
    const later = await state.takeConnectArmForGrant();
    if (!later.armed) throw new Error('expected a stamp');
    expect(later.grantedAt).toBeGreaterThanOrEqual(epoch);
  });

  it('add keeps insertion order, refuses duplicates and more than 10 credentials', async () => {
    const { state } = await make();
    const first = credential();
    await state.enrollCredential(setup('h', first));
    expect(await state.enrollCredential(add(first))).toEqual({ ok: false, reason: 'duplicate' });
    const ids = [first.id];
    for (let i = 0; i < 9; i++) {
      const c = credential();
      ids.push(c.id);
      expect(await state.enrollCredential(add(c))).toEqual({ ok: true, replaced: 0 });
    }
    expect(await state.enrollCredential(add(credential()))).toEqual({ ok: false, reason: 'too_many' });
    expect((await state.listCredentials()).map((c) => c.id)).toEqual(ids);
  });

  it('updateCredentialUse records the counter and last use; unknown ids are ignored', async () => {
    const { state, clock } = await make();
    const c = credential();
    await state.enrollCredential(setup('h', c));
    clock.advance(MIN);
    await state.updateCredentialUse(c.id, 42);
    await state.updateCredentialUse('unknown', 7);
    expect(await state.listCredentials()).toEqual([{ ...c, counter: 42, lastUsedAt: clock.now() }]);
  });

  it('deleteCredential never deletes the last credential', async () => {
    const { state } = await make();
    const a = credential();
    const b = credential();
    await state.enrollCredential(setup('h', a));
    expect(await state.deleteCredential(a.id)).toBe(false);
    await state.enrollCredential(add(b));
    expect(await state.deleteCredential('unknown')).toBe(false);
    expect(await state.deleteCredential(a.id)).toBe(true);
    expect(await state.deleteCredential(b.id)).toBe(false);
    expect((await state.listCredentials()).map((c) => c.id)).toEqual([b.id]);
  });

  it('add with a session hash stores nothing once that session has ended or expired (SEC-119)', async () => {
    const { state, clock } = await make();
    await state.enrollCredential(setup('h', credential()));
    await state.createSession('tok-1', 'csrf-1', 600);
    const added = credential();
    expect(await state.enrollCredential({ mode: 'add', credential: added, sessionHash: 'tok-1' })).toEqual({ ok: true, replaced: 0 });
    expect(await state.enrollCredential({ mode: 'add', credential: credential(), sessionHash: 'tok-none' })).toEqual({ ok: false, reason: 'no_session' });
    clock.advance(600_000);
    expect(await state.enrollCredential({ mode: 'add', credential: credential(), sessionHash: 'tok-1' })).toEqual({ ok: false, reason: 'no_session' });
    expect(await state.listCredentials()).toHaveLength(2);
  });

  it('deleteCredential with a session to keep ends every other session, and none when nothing was deleted', async () => {
    const { state } = await make();
    const a = credential();
    const b = credential();
    await state.enrollCredential(setup('h', a));
    for (const t of ['tok-1', 'tok-2']) await state.createSession(t, `csrf-${t}`, 600);
    expect(await state.deleteCredential(a.id, 'tok-1')).toBe(false);   // the last passkey
    expect(await state.getSession('tok-2')).not.toBeNull();
    await state.enrollCredential(add(b));
    expect(await state.deleteCredential(a.id, 'tok-1')).toBe(true);
    expect(await state.getSession('tok-1')).not.toBeNull();
    expect(await state.getSession('tok-2')).toBeNull();
  });

  it('two concurrent setup verifications with one token: exactly one succeeds', async () => {
    const { state } = await make();
    const a = credential();
    const b = credential();
    const results = await Promise.all([state.enrollCredential(setup('hash-x', a)), state.enrollCredential(setup('hash-x', b))]);
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    expect(results.filter((r) => !r.ok)).toEqual([{ ok: false, reason: 'setup_consumed' }]);
    const winner = results[0]!.ok ? a : b;
    expect((await state.listCredentials()).map((c) => c.id)).toEqual([winner.id]);
  });

  it('concurrent adds at the limit: exactly one more is accepted', async () => {
    const { state } = await make();
    await state.enrollCredential(setup('h', credential()));
    for (let i = 0; i < 8; i++) await state.enrollCredential(add(credential()));
    const results = await Promise.all(Array.from({ length: 6 }, () => state.enrollCredential(add(credential()))));
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    expect((await state.listCredentials())).toHaveLength(10);
  });

  it('validates arguments', async () => {
    const { state } = await make();
    await expectInvalid(state.enrollCredential(null as unknown as EnrollInput));
    await expectInvalid(state.enrollCredential({ mode: 'replace', credential: credential() } as unknown as EnrollInput));
    await expectInvalid(state.enrollCredential(setup('', credential())));
    await expectInvalid(state.enrollCredential(setup('x'.repeat(513), credential())));
    await expectInvalid(state.enrollCredential({ mode: 'setup', credential: credential() } as unknown as EnrollInput));
    await expectInvalid(state.enrollCredential(add(credential({ id: '' }))));
    await expectInvalid(state.enrollCredential(add(credential({ publicKey: new Uint8Array(0) }))));
    await expectInvalid(state.enrollCredential(add(credential({ publicKey: new Uint8Array(1025) }))));
    await expectInvalid(state.enrollCredential(add(credential({ publicKey: [1, 2] as unknown as Uint8Array }))));
    await expectInvalid(state.enrollCredential(add(credential({ name: 'n'.repeat(65) }))));
    await expectInvalid(state.enrollCredential(add(credential({ transports: Array.from({ length: 11 }, () => 'usb') }))));
    await expectInvalid(state.enrollCredential(add(credential({ transports: ['t'.repeat(33)] }))));
    await expectInvalid(state.enrollCredential(add(credential({ counter: -1 }))));
    await expectInvalid(state.enrollCredential(add(credential({ createdAt: Number.NaN }))));
    await expectInvalid(state.updateCredentialUse('id', 1.5));
    await expectInvalid(state.updateCredentialUse('', 1));
    await expectInvalid(state.deleteCredential(''));
    expect(await state.listCredentials()).toEqual([]);
    expect(await state.enrollCredential(setup('h', credential({ name: '', publicKey: new Uint8Array(1024) })))).toEqual({ ok: true, replaced: 0 });
  });
});

describe('enrollment (real object only)', () => {
  it('stores the public key as a BLOB and nothing secret', async () => {
    const s = await makeReal();
    await s.state.enrollCredential(setup('h', credential({ id: 'cid-1' })));
    const cols = await sql<{ name: string }>(s, `SELECT name FROM pragma_table_info('credentials') ORDER BY cid`);
    expect(cols.map((c) => c.name)).toEqual(['ord', 'id', 'public_key', 'counter', 'transports', 'name', 'created_at', 'last_used_at']);
    expect(await sql(s, 'SELECT typeof(public_key) AS t FROM credentials')).toEqual([{ t: 'blob' }]);
  });
});
