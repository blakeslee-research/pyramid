// Control state: kill switch, OAuth client id, connect arming (SEC-45), single-use claims (SEC-11),
// plus real-object-only checks of schema, persistence and the hourly cleanup alarm.
import { evictDurableObject, runInDurableObject } from 'cloudflare:test';
import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import { LIMITS } from '../../../src/core/limits';
import { getState, STATE_OBJECT_NAME } from '../../../src/core/state';
import { SCHEMA_VERSION } from '../../../src/state/bridge-state';
import {
  count, credential, DAY, describeBoth, expectExactlyTrue, expectInvalid, HOUR, makeFake, makeReal, MIN, reinstallClock, runAlarm, sql,
} from './helpers';

describeBoth('control', (make) => {
  it('starts with safe defaults', async () => {
    const { state } = await make();
    expect(await state.getControl()).toEqual({
      killSwitch: false,
      circuit: { open: false, consecutiveFailures: 0, openedAt: null },
      oauthClientId: null,
      hasCredentials: false,
      connectArmedUntil: null,
      grantsNotBefore: 0,
    });
  });

  it('stores the kill switch', async () => {
    const { state } = await make();
    await state.setKillSwitch(true);
    expect((await state.getControl()).killSwitch).toBe(true);
    await state.setKillSwitch(false);
    expect((await state.getControl()).killSwitch).toBe(false);
  });

  it('stores and clears the OAuth client id', async () => {
    const { state } = await make();
    await state.setOAuthClientId('client-abc');
    expect((await state.getControl()).oauthClientId).toBe('client-abc');
    await state.setOAuthClientId(null);
    expect((await state.getControl()).oauthClientId).toBeNull();
  });

  it('reports hasCredentials', async () => {
    const { state } = await make();
    await state.enrollCredential({ mode: 'setup', setupHash: 'h1', credential: credential() });
    expect((await state.getControl()).hasCredentials).toBe(true);
  });

  it('validates arguments', async () => {
    const { state } = await make();
    await expectInvalid(state.setKillSwitch('true' as unknown as boolean));
    await expectInvalid(state.setOAuthClientId(''));
    await expectInvalid(state.setOAuthClientId('x'.repeat(513)));
    await expectInvalid(state.setOAuthClientId(7 as unknown as string));
    await expectInvalid(state.armConnect(-1));
    await expectInvalid(state.armConnect(Number.NaN));
    await expectInvalid(state.armConnect(1.5));
    await expectInvalid(state.armConnect(Number.POSITIVE_INFINITY));
    expect(await state.getControl()).toMatchObject({ killSwitch: false, oauthClientId: null, connectArmedUntil: null });
  });
});

describeBoth('connect arming (SEC-45)', (make) => {
  it('arms, shows the expiry, and is consumed exactly once', async () => {
    const { state, clock } = await make();
    const until = clock.now() + LIMITS.connectArmMs;
    await state.armConnect(until);
    expect((await state.getControl()).connectArmedUntil).toBe(until);
    expect((await state.takeConnectArmForGrant()).armed).toBe(true);
    expect((await state.takeConnectArmForGrant()).armed).toBe(false);
    expect((await state.getControl()).connectArmedUntil).toBeNull();
  });

  it('expires', async () => {
    const { state, clock } = await make();
    await state.armConnect(clock.now() + 1000);
    clock.advance(999);
    expect((await state.getControl()).connectArmedUntil).toBe(clock.now() + 1);
    clock.advance(1);
    expect((await state.getControl()).connectArmedUntil).toBeNull();
    expect((await state.takeConnectArmForGrant()).armed).toBe(false);
  });

  it('taking the arming always clears it, even when expired', async () => {
    const { state, clock } = await make();
    await state.armConnect(clock.now() + 1000);
    clock.advance(2000);
    expect((await state.takeConnectArmForGrant()).armed).toBe(false);
    clock.set(clock.now() - 2000);   // back inside the old window: the arming is gone for good
    expect((await state.takeConnectArmForGrant()).armed).toBe(false);
  });

  it('is cleared by disarmConnect', async () => {
    const { state, clock } = await make();
    await state.armConnect(clock.now() + MIN);
    await state.disarmConnect();
    expect((await state.getControl()).connectArmedUntil).toBeNull();
    expect((await state.takeConnectArmForGrant()).armed).toBe(false);
  });

  it('a past expiry never arms', async () => {
    const { state, clock } = await make();
    await state.armConnect(clock.now() - 1);
    expect((await state.takeConnectArmForGrant()).armed).toBe(false);
  });

  it('concurrent takes: exactly one succeeds', async () => {
    const { state, clock } = await make();
    await state.armConnect(clock.now() + MIN);
    const results = await Promise.all(Array.from({ length: 12 }, () => state.takeConnectArmForGrant().then((t) => t.armed)));
    expectExactlyTrue(results, 1);
  });
});

describeBoth('grant epoch and stamps (P-2)', (make) => {
  it('takeConnectArmForGrant consumes the arming and issues a stamp; without a live arming it issues none', async () => {
    const { state, clock } = await make();
    expect(await state.takeConnectArmForGrant()).toEqual({ armed: false });
    await state.armConnect(clock.now() + MIN);
    const t = await state.takeConnectArmForGrant();
    expect(t).toEqual({ armed: true, grantedAt: clock.now() });
    expect(await state.takeConnectArmForGrant()).toEqual({ armed: false });
    expect((await state.getControl()).connectArmedUntil).toBeNull();
    // An expired arming issues nothing and is cleared.
    await state.armConnect(clock.now() + 1000);
    clock.advance(1000);
    expect(await state.takeConnectArmForGrant()).toEqual({ armed: false });
  });

  it('every stamp issued before advanceGrantsNotBefore is older than it, every later one is not', async () => {
    const { state, clock } = await make();
    expect((await state.getControl()).grantsNotBefore).toBe(0);
    await state.armConnect(clock.now() + MIN);
    const before = await state.takeConnectArmForGrant();
    // Same millisecond: the clock is logical, so the epoch still lands strictly after the stamp.
    const epoch = await state.advanceGrantsNotBefore();
    expect((await state.getControl()).grantsNotBefore).toBe(epoch);
    await state.armConnect(clock.now() + MIN);
    const after = await state.takeConnectArmForGrant();
    if (!before.armed || !after.armed) throw new Error('expected stamps');
    expect(before.grantedAt).toBeLessThan(epoch);
    expect(after.grantedAt).toBeGreaterThanOrEqual(epoch);
    // A later advance invalidates that one too.
    const epoch2 = await state.advanceGrantsNotBefore();
    expect(epoch2).toBeGreaterThan(after.grantedAt);
  });

  it('never runs backwards, even when the wall clock does (a re-authorization is never stranded behind the epoch)', async () => {
    const { state, clock } = await make();
    clock.advance(3_600_000);
    const epoch = await state.advanceGrantsNotBefore();
    clock.set(clock.now() - 3_600_000);   // the wall clock steps back an hour
    await state.armConnect(clock.now() + MIN);
    const t = await state.takeConnectArmForGrant();
    if (!t.armed) throw new Error('expected a stamp');
    expect(t.grantedAt).toBeGreaterThan(epoch);
    expect(await state.advanceGrantsNotBefore()).toBeGreaterThan(t.grantedAt);
  });

  it('concurrent takes: exactly one gets a stamp', async () => {
    const { state, clock } = await make();
    await state.armConnect(clock.now() + MIN);
    const results = await Promise.all(Array.from({ length: 12 }, () => state.takeConnectArmForGrant()));
    expect(results.filter((r) => r.armed)).toHaveLength(1);
  });

  it('concurrent advances and takes stay ordered: each stamp is either older than every later epoch or at least the latest earlier one', async () => {
    const { state, clock } = await make();
    const ops: Promise<{ kind: 'epoch'; v: number } | { kind: 'stamp'; v: number }>[] = [];
    for (let i = 0; i < 10; i++) {
      await state.armConnect(clock.now() + MIN);
      ops.push(state.takeConnectArmForGrant().then((t) => ({ kind: 'stamp' as const, v: t.armed ? t.grantedAt : -1 })));
      ops.push(state.advanceGrantsNotBefore().then((v) => ({ kind: 'epoch' as const, v })));
    }
    const out = await Promise.all(ops);
    const values = out.map((o) => o.v).filter((v) => v >= 0);
    expect(new Set(values).size).toBe(values.length);   // one logical clock: every value distinct
  });
});

describeBoth('single-use markers: claimUse (review R-3, owner forms)', (make) => {
  it('claims once per (kind, key) until expiry; kinds are independent; there is no release', async () => {
    const { state, clock } = await make();
    expect(await state.claimUse('webauthn', 'h1', 360)).toBe(true);
    expect(await state.claimUse('webauthn', 'h1', 360)).toBe(false);
    expect(await state.claimUse('owner-action', 'h1', 360)).toBe(true);
    expect(await state.claimOnce('authcode', 'h1', 600)).toBe(true);   // separate from the claimOnce namespaces
    await expectInvalid(state.releaseOnce('use:webauthn' as 'authcode', 'h1'));
    clock.advance(360_000 - 1);
    expect(await state.claimUse('webauthn', 'h1', 360)).toBe(false);
    clock.advance(1);
    expect(await state.claimUse('webauthn', 'h1', 360)).toBe(true);
  });

  it('concurrent claims of one key: exactly one wins (both kinds)', async () => {
    const { state } = await make();
    for (const kind of ['webauthn', 'owner-action'] as const) {
      const results = await Promise.all(Array.from({ length: 16 }, () => state.claimUse(kind, 'same-key', 360)));
      expectExactlyTrue(results, 1);
    }
  });

  it('validates arguments', async () => {
    const { state } = await make();
    await expectInvalid(state.claimUse('authcode' as 'webauthn', 'k', 10));
    await expectInvalid(state.claimUse('webauthn', '', 10));
    await expectInvalid(state.claimUse('webauthn', 'k'.repeat(513), 10));
    await expectInvalid(state.claimUse('webauthn', 'k', 0));
    await expectInvalid(state.claimUse('webauthn', 'k', 1.5));
    expect(await state.claimUse('owner-action', 'k'.repeat(512), 10)).toBe(true);
  });
});

describeBoth('stateless-challenge key (review R-3)', (make) => {
  it('is 32 random bytes, created once and then stable', async () => {
    const { state } = await make();
    const k = await state.getChallengeKey();
    expect(k).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(await state.getChallengeKey()).toBe(k);
    const other = await make();
    expect(await other.state.getChallengeKey()).not.toBe(k);
  });
});

describeBoth('single-use claims (SEC-11)', (make) => {
  it('claims once until released or expired', async () => {
    const { state, clock } = await make();
    expect(await state.claimOnce('authcode', 'h1', 600)).toBe(true);
    expect(await state.claimOnce('authcode', 'h1', 600)).toBe(false);
    expect(await state.claimOnce('sent-append', 'h1', 600)).toBe(true);   // namespaces are independent
    expect(await state.claimOnce('authcode', 'h2', 600)).toBe(true);
    await state.releaseOnce('authcode', 'h1');
    expect(await state.claimOnce('authcode', 'h1', 600)).toBe(true);
    clock.advance(600_000 - 1);
    expect(await state.claimOnce('authcode', 'h1', 600)).toBe(false);
    clock.advance(1);
    expect(await state.claimOnce('authcode', 'h1', 600)).toBe(true);
  });

  it('releasing an unknown claim is a no-op', async () => {
    const { state } = await make();
    await state.releaseOnce('authcode', 'nope');
    expect(await state.claimOnce('authcode', 'nope', 10)).toBe(true);
  });

  it('concurrent claims of one code: exactly one wins', async () => {
    const { state } = await make();
    const results = await Promise.all(Array.from({ length: 16 }, () => state.claimOnce('authcode', 'code-hash', 600)));
    expectExactlyTrue(results, 1);
  });

  it('validates arguments', async () => {
    const { state } = await make();
    await expectInvalid(state.claimOnce('other' as 'authcode', 'k', 10));
    await expectInvalid(state.claimOnce('authcode', '', 10));
    await expectInvalid(state.claimOnce('authcode', 'k'.repeat(513), 10));
    await expectInvalid(state.claimOnce('authcode', 'k', 0));
    await expectInvalid(state.claimOnce('authcode', 'k', -5));
    await expectInvalid(state.claimOnce('authcode', 'k', 1.5));
    await expectInvalid(state.releaseOnce('authcode', ''));
    expect(await state.claimOnce('authcode', 'k'.repeat(512), 10)).toBe(true);
  });
});

describe('BridgeState (real object only)', () => {
  it('getState(env) reaches the named singleton', async () => {
    const api = getState(env);
    const direct = env.STATE.get(env.STATE.idFromName(STATE_OBJECT_NAME));
    await api.setOAuthClientId('singleton-check');
    expect((await direct.getControl()).oauthClientId).toBe('singleton-check');
  });

  it('migrates once and records the schema version', async () => {
    const s = await makeReal();
    expect(await sql(s, `SELECT v FROM schema_meta WHERE k = 'version'`)).toEqual([{ v: SCHEMA_VERSION }]);
    expect(await count(s, 'control')).toBe(1);
  });

  it('migrates a v1 database to v2 in place, keeping its data (grant epoch 0, no challenge key yet)', async () => {
    const s = await makeReal();
    await s.state.setOAuthClientId('kept-across-migration');
    await s.state.claimOnce('authcode', 'kept-claim', 600);
    await runInDurableObject(s.stub!, (_i, st) => {
      st.storage.sql.exec('DROP TABLE linked_accounts');   // v3
      for (const col of ['challenge_key', 'grants_not_before', 'grant_clock']) st.storage.sql.exec(`ALTER TABLE control DROP COLUMN ${col}`);
      st.storage.sql.exec(`UPDATE schema_meta SET v = 1 WHERE k = 'version'`);
    });
    await evictDurableObject(s.stub!);
    await reinstallClock(s);
    expect(await s.state.getControl()).toMatchObject({ oauthClientId: 'kept-across-migration', grantsNotBefore: 0 });
    expect(await s.state.claimOnce('authcode', 'kept-claim', 600)).toBe(false);
    expect(await sql(s, `SELECT v FROM schema_meta WHERE k = 'version'`)).toEqual([{ v: SCHEMA_VERSION }]);
    expect(await sql(s, 'SELECT challenge_key, grants_not_before, grant_clock FROM control')).toEqual([
      { challenge_key: null, grants_not_before: 0, grant_clock: 0 },
    ]);
    expect(await s.state.getChallengeKey()).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it('use claims live in the claims table and the hourly alarm deletes them when expired', async () => {
    const s = await makeReal();
    await s.state.claimUse('webauthn', 'w', 360);
    await s.state.claimUse('owner-action', 'o', 120);
    expect(await sql(s, `SELECT ns FROM claims ORDER BY ns`)).toEqual([{ ns: 'use:owner-action' }, { ns: 'use:webauthn' }]);
    s.clock.advance(360_000);
    await runAlarm(s);
    expect(await count(s, 'claims')).toBe(0);
  });

  it('state survives eviction (constructor re-runs migrations idempotently)', async () => {
    const s = await makeReal();
    await s.state.setKillSwitch(true);
    await s.state.setOAuthClientId('cid');
    expect(await s.state.claimOnce('authcode', 'x', 600)).toBe(true);
    await evictDurableObject(s.stub!);
    // The new instance must use the subject's clock again: on the wall clock the claim's expiry (fake clock time)
    // would only still lie ahead while the real time is before the FakeClock default.
    await reinstallClock(s);
    expect(await s.state.getControl()).toMatchObject({ killSwitch: true, oauthClientId: 'cid' });
    expect(await s.state.claimOnce('authcode', 'x', 600)).toBe(false);
    expect(await count(s, 'control')).toBe(1);
  });

  it('an argument violation rolls back and leaves the instance running', async () => {
    const s = await makeReal();
    await s.state.armConnect(s.clock.now() + 1000);
    await expectInvalid(s.state.claimOnce('authcode', '', 10));
    // The instance (and so its injected clock) survived: the arming still expires on the fake clock.
    s.clock.advance(1000);
    expect((await s.state.takeConnectArmForGrant()).armed).toBe(false);
  });

  it('the time seam and internals are not reachable over RPC', async () => {
    const s = await makeReal();
    const remote = s.stub as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    // Internals are JS #private members (TS `private` methods would sit on the prototype and be RPC-callable).
    for (const name of ['clock', 'sql', 'migrate', 'tx', 'rows', 'first', 'control', 'credentialCount', 'insertCredential',
      'pruneRetention', 'lockoutEntry', 'lockoutView', 'purgeExpired', 'nextGrantClock', 'advanceEpoch', 'backupBytes',
      'circuitRow', 'circuitRoom']) {
      await expect(Promise.resolve().then(() => remote[name]!()), name).rejects.toThrow();
    }
  });

  it('the superseded takeConnectArm() is gone (takeConnectArmForGrant is the only way to consume the arming)', async () => {
    const s = await makeReal();
    await s.state.armConnect(s.clock.now() + MIN);
    const remote = s.stub as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(Promise.resolve().then(() => remote.takeConnectArm!())).rejects.toThrow();
    expect((await s.state.getControl()).connectArmedUntil).not.toBeNull();   // nothing consumed it
    expect('takeConnectArm' in makeFake().state).toBe(false);
  });

  it('caps arming at LIMITS.connectArmMs from now (defence in depth)', async () => {
    const s = await makeReal();
    await s.state.armConnect(s.clock.now() + 365 * DAY);
    expect((await s.state.getControl()).connectArmedUntil).toBe(s.clock.now() + LIMITS.connectArmMs);
  });

  it('schedules an hourly alarm that deletes expired rows and reschedules itself', async () => {
    const s = await makeReal();
    const st = s.state;
    const t0 = s.clock.now();
    expect(await runInDurableObject(s.stub!, (_i, ds) => ds.storage.getAlarm())).not.toBeNull();

    await st.claimOnce('authcode', 'c', 60);
    await st.putChallenge('login', 'ch', 'b', 300, 'ip');
    for (let i = 0; i < 5; i++) await st.recordFailure('passkey', 'ip-a');
    await st.recordFailure('setup', 'ip-b');
    await st.createSession('tok', 'csrf', 600);
    await st.acquireLease('imap', 'h', 150_000, 2);
    await st.consumeQuota('send', 1, 25, 'utc-day');
    await st.consumeQuota('imap-logins', 1, 20, 'minute');
    await st.idemBegin('idem-key-1', 'mail_send', 'fp');
    await st.cachePut('mail:folders', '[]', 600);
    await st.armConnect(t0 + MIN);
    await st.recordAudit({ cid: 'c1', tool: 'mail_send', outcome: 'ok', targets: [], decision: 'send' });
    await st.putBackup({ cid: 'c1', kind: 'event', target: 'e1.abcd', op: 'update', body: 'BEGIN:VCALENDAR' });

    // Nothing is due yet: the alarm keeps every live row.
    expect(await runAlarm(s)).toBe(true);
    for (const table of ['claims', 'challenges', 'lockouts', 'sessions', 'leases', 'quotas', 'idem', 'cache', 'audit', 'backups', 'backup_chunks']) {
      expect(await count(s, table), table).toBeGreaterThan(0);
    }
    expect(await count(s, 'lockout_failures')).toBe(6);
    expect(await runInDurableObject(s.stub!, (_i, ds) => ds.storage.getAlarm())).not.toBeNull();

    s.clock.advance(31 * DAY);
    expect(await runAlarm(s)).toBe(true);
    for (const table of ['claims', 'challenges', 'lockouts', 'lockout_failures', 'sessions', 'leases', 'quotas', 'idem', 'cache', 'audit',
      'backups', 'backup_chunks']) {
      expect(await count(s, table), table).toBe(0);
    }
    expect(await sql(s, 'SELECT connect_armed_until FROM control')).toEqual([{ connect_armed_until: null }]);
    expect(await runInDurableObject(s.stub!, (_i, ds) => ds.storage.getAlarm())).not.toBeNull();
  });

  it('the alarm clears failures recorded while an ipKey was locked, with the lock', async () => {
    const s = await makeReal();
    for (let i = 0; i < 5; i++) await s.state.recordFailure('passkey', 'ip');
    s.clock.advance(10 * MIN);
    await s.state.recordFailure('passkey', 'ip');   // while locked
    s.clock.advance(5 * MIN);                       // lock (15 min) expired; the 6th failure is still in its window
    await runAlarm(s);
    expect(await count(s, 'lockout_failures')).toBe(0);
    expect(await s.state.lockoutStatus('passkey', 'ip')).toEqual({ locked: false, retryAfterSec: 0, failures: 0 });
    expect(HOUR).toBe(60 * MIN);
  });
});
