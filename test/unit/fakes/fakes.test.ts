// Each shared fake performs its basic contract (S). Other workstreams rely on these.
import { describe, expect, it } from 'vitest';
import {
  generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { BridgeError } from '../../../src/core/errors';
import { StreamReader, StreamWriter } from '../../../src/core/transport';
import { createFakeServices, FAKE_IDS } from '../../fakes/fake-services';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { ScriptedConnector, ScriptedTransport } from '../../fakes/scripted-transport';
import { SoftAuthenticator } from '../../fakes/soft-authenticator';
import { createTestDeps } from '../../fakes/test-deps';

const dec = new TextDecoder();

describe('ScriptedTransport', () => {
  it('plays a short IMAP-like exchange and records the client side', async () => {
    const t = new ScriptedTransport([
      { s: '* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] ready' },
      { c: 'a1 CAPABILITY' },
      { s: '* CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR' },
      { s: 'a1 OK CAPABILITY completed' },
      { c: /^a2 AUTHENTICATE PLAIN [A-Za-z0-9+/=]+$/ },
      { s: 'a2 OK Authenticated' },
      { c: 'a3 LOGOUT' },
      { s: '* BYE bye' },
      { s: 'a3 OK' },
      { close: true },
    ]);
    await t.opened;
    const r = new StreamReader(t.readable, { maxLineBytes: 1024 });
    const w = new StreamWriter(t.writable);
    expect(dec.decode(await r.readLine(1000))).toBe('* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] ready');
    await w.write('a1 CAPABILITY\r\n');
    expect(dec.decode(await r.readLine(1000))).toContain('SASL-IR');
    expect(dec.decode(await r.readLine(1000))).toBe('a1 OK CAPABILITY completed');
    // A command split across two writes still matches.
    await w.write('a2 AUTHENTICATE PLAIN ');
    await w.write(`${btoa('\0owner\0pw')}\r\n`);
    expect(dec.decode(await r.readLine(1000))).toBe('a2 OK Authenticated');
    await w.write('a3 LOGOUT\r\n');
    expect(dec.decode(await r.readLine(1000))).toBe('* BYE bye');
    expect(dec.decode(await r.readLine(1000))).toBe('a3 OK');
    await expect(r.readLine(1000)).rejects.toMatchObject({ code: 'upstream_unavailable', detail: { reason: 'eof' } });
    t.assertDone();
    expect(t.written()).toContain('a3 LOGOUT\r\n');
  });

  it('supports the SMTP STARTTLS upgrade and rejects a mismatching write', async () => {
    const t = new ScriptedTransport([
      { s: '220 smtp ready' }, { c: 'STARTTLS' }, { s: '220 go ahead' }, { tls: true }, { c: 'EHLO bridge.test' }, { s: '250 hi' },
    ]);
    let r = new StreamReader(t.readable, { maxLineBytes: 1000 });
    let w = new StreamWriter(t.writable);
    await r.readLine(1000);
    await w.write('STARTTLS\r\n');
    await r.readLine(1000);
    r.release();
    w.release();
    const t2 = t.startTls();
    r = new StreamReader(t2.readable, { maxLineBytes: 1000 });
    w = new StreamWriter(t2.writable);
    await w.write('EHLO bridge.test\r\n');
    expect(dec.decode(await r.readLine(1000))).toBe('250 hi');
    t.assertDone();
    expect(t.upgraded).toBe(true);

    const bad = new ScriptedTransport([{ s: '220 ready' }, { c: 'EHLO bridge.test' }]);
    const bw = new StreamWriter(bad.writable);
    await expect(bw.write('AUTH PLAIN xyz\r\n')).rejects.toBeInstanceOf(BridgeError);
    expect(() => bad.assertDone()).toThrow(/expected "EHLO bridge.test\\r\\n"/);
  });

  it('plugs into the real egress via ScriptedConnector', async () => {
    const conn = new ScriptedConnector([{ openError: true }, [{ s: '* OK ready' }]]);
    const t = createTestDeps({ connect: conn.connect });
    const tr = await t.egress.openTcp('imap', 5000);   // the first connect fails before `opened` and is retried
    expect(conn.calls.map((c) => `${c.hostname}:${c.port}:${c.secureTransport}`)).toEqual([
      'imap.mail.me.com:993:on', 'imap.mail.me.com:993:on',
    ]);
    const r = new StreamReader(tr.readable, { maxLineBytes: 100 });
    expect(dec.decode(await r.readLine(1000))).toBe('* OK ready');
    conn.assertDone();
  });
});

describe('FakeState', () => {
  it('enforces single-use claims atomically, with release and expiry', async () => {
    const clock = new FakeClock();
    const s = new FakeState({ now: clock.now });
    const results = await Promise.all([s.claimOnce('authcode', 'h1', 600), s.claimOnce('authcode', 'h1', 600)]);
    expect(results.filter(Boolean)).toHaveLength(1);
    expect(await s.claimOnce('authcode', 'h1', 600)).toBe(false);
    expect(await s.claimOnce('sent-append', 'h1', 600)).toBe(true);   // namespaces are separate
    await s.releaseOnce('authcode', 'h1');
    expect(await s.claimOnce('authcode', 'h1', 600)).toBe(true);
    clock.advance(600_001);
    expect(await s.claimOnce('authcode', 'h1', 600)).toBe(true);
    expect((await s.takeConnectArmForGrant()).armed).toBe(false);
    await s.armConnect(clock.now() + 600_000);
    expect((await s.takeConnectArmForGrant()).armed).toBe(true);
    expect((await s.takeConnectArmForGrant()).armed).toBe(false);
  });

  it('enforces argument limits with a plain Error (as a DO RPC failure arrives)', async () => {
    const s = new FakeState();
    const e = await s.claimOnce('authcode', 'k'.repeat(513), 600).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(Error);
    expect(e).not.toBeInstanceOf(BridgeError);
    await expect(s.claimOnce('nope' as 'authcode', 'k', 600)).rejects.toThrow();
    await expect(s.putBackup({ cid: 'c', kind: 'event', target: 'e1.x', op: 'update', body: 'x'.repeat(1_000_001) })).rejects.toThrow();
    await expect(s.recordAudit({ cid: 'c', tool: 't', outcome: 'ok', targets: Array(51).fill('x'), decision: null })).rejects.toThrow();
    await expect(s.consumeQuota('send', 1.5, 25, 'utc-day')).rejects.toThrow();
    expect(await s.claimOnce('authcode', 'k'.repeat(512), 600)).toBe(true);
  });

  it('validates the releaseLease holder even when no lease of that kind exists (as the real object does)', async () => {
    const s = new FakeState();
    await expect(s.releaseLease('imap', '')).rejects.toThrow('invalid argument holder');
    await expect(s.releaseLease('smtp', 'h'.repeat(513))).rejects.toThrow('invalid argument holder');
    await expect(s.releaseLease('imap', 5 as unknown as string)).rejects.toThrow('invalid argument holder');
    await expect(s.releaseLease('nope' as 'imap', 'h')).rejects.toThrow('invalid argument kind');
    await expect(s.releaseLease('imap', 'never-acquired')).resolves.toBeUndefined();
    await s.acquireLease('imap', 'h1', 60_000, 2);
    await expect(s.releaseLease('imap', '')).rejects.toThrow('invalid argument holder');
    expect(s.leaseHolders('imap')).toEqual(['h1']);
  });

  it('caps armConnect at now + 10 minutes (LIMITS.connectArmMs) like the real object', async () => {
    const clock = new FakeClock();
    const s = new FakeState({ now: clock.now });
    await s.armConnect(clock.now() + 3_600_000);
    expect((await s.getControl()).connectArmedUntil).toBe(clock.now() + 600_000);
    await s.armConnect(clock.now() + 30_000);   // a shorter arm is kept as given
    expect((await s.getControl()).connectArmedUntil).toBe(clock.now() + 30_000);
    await s.armConnect(Number.MAX_SAFE_INTEGER);
    expect((await s.getControl()).connectArmedUntil).toBe(clock.now() + 600_000);
    clock.advance(600_001);
    expect((await s.takeConnectArmForGrant()).armed).toBe(false);
    await expect(s.armConnect(Number.POSITIVE_INFINITY)).rejects.toThrow('invalid argument untilMs');
  });

  it('throws a plain Error on a TTL whose computed expiry is not finite, without changing state', async () => {
    const s = new FakeState();
    const huge = Number.MAX_VALUE;   // finite, but huge * 1000 overflows to Infinity
    const errs = await Promise.all([
      s.claimOnce('authcode', 'k', huge).catch((x: unknown) => x),
      s.putChallenge('login', 'c', 'b', huge, 'ip').catch((x: unknown) => x),
      s.createSession('t', 'c', huge).catch((x: unknown) => x),
      s.cachePut('mail:folders', 'v', huge).catch((x: unknown) => x),
      s.claimUse('webauthn', 'k', huge).catch((x: unknown) => x),
    ]);
    for (const e of errs) {
      expect(e).toBeInstanceOf(Error);
      expect(e).not.toBeInstanceOf(BridgeError);
    }
    expect((errs[0] as Error).message).toContain('ttlSec');
    // ttlMs overflows only against an extreme clock (now + ttl rounds back to MAX_VALUE otherwise).
    const far = new FakeState({ now: () => Number.MAX_VALUE });
    const leaseErr = await far.acquireLease('imap', 'h', Number.MAX_VALUE, 1).catch((x: unknown) => x);
    expect(leaseErr).toBeInstanceOf(Error);
    expect(leaseErr).not.toBeInstanceOf(BridgeError);
    expect((leaseErr as Error).message).toContain('ttlMs');
    expect(far.leaseHolders('imap')).toEqual([]);
    expect(s.claims.size).toBe(0);
    expect(s.challenges).toHaveLength(0);
    expect(await s.getSession('t')).toBeNull();
    expect(await s.cacheGet('mail:folders')).toBeNull();
    expect(s.leaseHolders('imap')).toEqual([]);
    // A large but representable TTL is still accepted.
    expect(await s.claimOnce('authcode', 'k', 1e12)).toBe(true);
  });

  it('applies quotas all-or-nothing and per-IP lockouts', async () => {
    const s = new FakeState();
    expect(await s.consumeQuota('deletes', 3, 3, 'utc-day')).toEqual({ allowed: true, used: 3, limit: 3 });
    expect(await s.consumeQuota('deletes', 1, 3, 'utc-day')).toEqual({ allowed: false, used: 3, limit: 3 });
    expect(await s.consumeQuota('deletes', 0, 3, 'utc-day')).toEqual({ allowed: true, used: 3, limit: 3 });
    for (let i = 0; i < 5; i++) await s.recordFailure('passkey', 'ipA');
    expect((await s.lockoutStatus('passkey', 'ipA')).locked).toBe(true);
    expect((await s.lockoutStatus('passkey', 'ipB')).locked).toBe(false);
  });
});

describe('fake services', () => {
  it('records calls and honours overrides', async () => {
    const f = createFakeServices();
    const res = await f.mail.send({ to: ['friend@example.org'], subject: 's', body: 'b' });
    expect(res.disposition).toBe('sent');
    f.calendar.impl.getEvent = async () => { throw new BridgeError('not_found'); };
    await expect(f.calendar.getEvent(FAKE_IDS.event)).rejects.toMatchObject({ code: 'not_found' });
    expect(f.callsTo('mail', 'send')).toHaveLength(1);
    const t = createTestDeps({ env: { CAP_CONTACTS_READ: 'false', CAP_CONTACTS_WRITE: 'false' } });
    const services = f.factory()(t.deps, t.sctx);
    expect(services.contacts).toBeNull();
    expect(services.mail).toBe(f.mail);
  });
});

describe('SoftAuthenticator', () => {
  const origin = 'https://bridge.test';
  const rpID = 'bridge.test';

  it('produces a registration and an assertion that @simplewebauthn/server verifies', async () => {
    const auth = new SoftAuthenticator({ origin });
    const regOpts = await generateRegistrationOptions({
      rpName: 'bridge', rpID, userName: 'owner', userID: new Uint8Array(32).fill(7), attestationType: 'none',
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    });
    const reg = await verifyRegistrationResponse({
      response: await auth.register(regOpts), expectedChallenge: regOpts.challenge, expectedOrigin: origin, expectedRPID: rpID,
      requireUserVerification: true,
    });
    expect(reg.verified).toBe(true);
    const credential = reg.registrationInfo!.credential;
    expect(credential.id).toBe(auth.credentials[0]!.id);

    const authOpts = await generateAuthenticationOptions({ rpID, userVerification: 'required', allowCredentials: [{ id: credential.id }] });
    const asn = await auth.assert(authOpts);
    expect(asn.response.userHandle).toBe(regOpts.user.id);
    const v = await verifyAuthenticationResponse({
      response: asn, expectedChallenge: authOpts.challenge, expectedOrigin: origin, expectedRPID: rpID, credential, requireUserVerification: true,
    });
    expect(v.verified).toBe(true);
    expect(v.authenticationInfo.newCounter).toBe(1);

    // Negative knobs: no user verification, a tampered signature.
    const noUv = await auth.assert(authOpts, { userVerified: false });
    await expect(verifyAuthenticationResponse({
      response: noUv, expectedChallenge: authOpts.challenge, expectedOrigin: origin, expectedRPID: rpID, credential, requireUserVerification: true,
    })).rejects.toThrow();
    const tampered = await auth.assert(authOpts, { tamperSignature: true });
    const tv = await verifyAuthenticationResponse({
      response: tampered, expectedChallenge: authOpts.challenge, expectedOrigin: origin, expectedRPID: rpID, credential, requireUserVerification: true,
    }).catch(() => ({ verified: false }));
    expect(tv.verified).toBe(false);
  });
});

// Schema v5 (D4c-0b): FakeState's getMailRemoveDefault / setMailRemoveDefault behave like BridgeState's (the real object
// runs the same assertions in test/unit/state/mail-remove.test.ts), and go through the fake's call recording.
describe('FakeState: the removed-mail preference (schema v5)', () => {
  const INVALID: readonly unknown[] = ['Trash', 'ARCHIVE', '', 'junk', null, undefined, 1, true, {}, ['trash']];

  it('defaults to archive, round-trips to trash and back, and records every call', async () => {
    const s = new FakeState();
    expect(s.mailRemoveTo).toBe('archive');
    expect(await s.getMailRemoveDefault()).toBe('archive');
    await s.setMailRemoveDefault('trash');
    expect(s.mailRemoveTo).toBe('trash');
    expect(await s.getMailRemoveDefault()).toBe('trash');
    await s.setMailRemoveDefault('archive');
    expect(await s.getMailRemoveDefault()).toBe('archive');
    expect(s.calls.map((c) => [c.method, c.args])).toEqual([
      ['getMailRemoveDefault', []], ['setMailRemoveDefault', ['trash']], ['getMailRemoveDefault', []],
      ['setMailRemoveDefault', ['archive']], ['getMailRemoveDefault', []],
    ]);
  });

  it('refuses every other value with a plain invalid-argument Error naming `to`, and keeps the stored value', async () => {
    const s = new FakeState();
    await s.setMailRemoveDefault('trash');
    for (const v of INVALID) {
      const e: unknown = await s.setMailRemoveDefault(v as 'trash').then(() => undefined, (x: unknown) => x);
      expect(e, String(v)).toBeInstanceOf(Error);
      expect(e).not.toBeInstanceOf(BridgeError);
      expect((e as Error).message).toBe('fake-state: invalid argument to');
      expect(s.mailRemoveTo).toBe('trash');
    }
    expect(await s.getMailRemoveDefault()).toBe('trash');
    expect(s.callCount('setMailRemoveDefault')).toBe(1 + INVALID.length);
  });

  it('reads any stored value other than exactly trash as archive', async () => {
    const s = new FakeState();
    for (const raw of ['junk', 'Trash', 'TRASH', ' trash', '', 'archive']) {
      s.mailRemoveTo = raw;
      expect(await s.getMailRemoveDefault(), raw).toBe('archive');
    }
    s.mailRemoveTo = 'trash';
    expect(await s.getMailRemoveDefault()).toBe('trash');
  });

  it('honours failNext for both methods without changing the value', async () => {
    const s = new FakeState();
    s.failNext('getMailRemoveDefault');
    await expect(s.getMailRemoveDefault()).rejects.toThrow('fake-state: injected getMailRemoveDefault failure');
    expect(await s.getMailRemoveDefault()).toBe('archive');
    s.failNext('setMailRemoveDefault');
    await expect(s.setMailRemoveDefault('trash')).rejects.toThrow('fake-state: injected setMailRemoveDefault failure');
    expect(s.mailRemoveTo).toBe('archive');
    await s.setMailRemoveDefault('trash');
    expect(s.mailRemoveTo).toBe('trash');
  });

  it('leaves getControl\'s shape unchanged and reports schema v5 (min_reader 3) in storageStats', async () => {
    const s = new FakeState();
    await s.setMailRemoveDefault('trash');
    expect(Object.keys(await s.getControl()).sort()).toEqual(
      ['circuit', 'connectArmedUntil', 'grantsNotBefore', 'hasCredentials', 'killSwitch', 'oauthClientId']);
    expect(await s.storageStats()).toMatchObject({ schemaVersion: 5, minReader: 3, codeVersion: 5 });
  });
});
