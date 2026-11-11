// SimpleWebAuthn wrappers (DESIGN §5.1; SEC-6, SEC-7) against FakeState and SoftAuthenticator.
import { describe, expect, it } from 'vitest';
import {
  CHALLENGE_CLAIM_TTL_SEC, authenticationOptions, checkAuthentication, checkRegistration, clientDataChallenge, credentialName,
  registrationOptions, verifyAuthentication, verifyRegistration, verifyStatelessChallenge,
} from '../../../src/auth/passkey';
import { b64urlDecode, b64urlEncode, sha256Hex } from '../../../src/core/crypto';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { SoftAuthenticator } from '../../fakes/soft-authenticator';
import { createTestDeps } from '../../fakes/test-deps';

const ORIGIN = 'https://bridge.test';
const IP = 'ipkey-0001';

function setup() {
  const clock = new FakeClock(Date.UTC(2026, 10, 11, 12));
  const state = new FakeState({ now: clock.now });
  const t = createTestDeps({ state, now: clock.now });
  return { ...t, clock, auth: new SoftAuthenticator({ origin: ORIGIN }) };
}

async function enrolled() {
  const s = setup();
  const options = await registrationOptions(s.deps, 'register', 'bind-setup', IP);
  const out = await checkRegistration(s.deps, await s.auth.register(options), 'register', 'bind-setup');
  if (!out.ok) throw new Error(`registration failed: ${out.reason}`);
  await s.state.enrollCredential({ mode: 'setup', setupHash: 'h'.repeat(64), credential: { ...out.credential, name: 'k1' } });
  return s;
}

describe('registration', () => {
  it('options: our RP, the DO user id, resident key + UV required, no attestation; challenge stored for 300 s', async () => {
    const s = setup();
    const o = await registrationOptions(s.deps, 'register', 'bind-1', IP);
    expect(o.rp).toEqual({ name: 'iCloud MCP Bridge', id: 'bridge.test' });
    expect(o.user.id).toBe(s.state.webauthnUserId);
    expect(o.authenticatorSelection).toMatchObject({ residentKey: 'required', requireResidentKey: true, userVerification: 'required' });
    expect(o.attestation).toBe('none');
    expect(o.excludeCredentials).toEqual([]);
    expect(s.state.challenges).toEqual([expect.objectContaining({ purpose: 'register', challenge: o.challenge, bind: 'bind-1', ipKey: IP, expiresAt: s.clock.now() + 300_000 })]);
  });
  it('add-passkey options exclude the enrolled credentials', async () => {
    const s = await enrolled();
    const o = await registrationOptions(s.deps, 'add-passkey', 'bind-2', IP);
    expect(o.excludeCredentials?.map((c) => c.id)).toEqual([s.state.credentials[0]?.id]);
  });
  it('verifies a good registration into an unnamed StoredCredential', async () => {
    const s = setup();
    const o = await registrationOptions(s.deps, 'register', 'b', IP);
    const cred = await verifyRegistration(s.deps, await s.auth.register(o), 'register', 'b');
    expect(cred).toMatchObject({ id: s.auth.credentials[0]?.id, counter: 0, transports: ['internal'], name: '', createdAt: s.clock.now(), lastUsedAt: null });
    expect(cred?.publicKey).toBeInstanceOf(Uint8Array);
    expect(s.state.challenges).toHaveLength(0);
  });
  it.each([
    ['without user verification', { userVerified: false }, 'verify'],
    ['from another origin', { origin: 'https://evil.test' }, 'verify'],
    ['for another RP ID', { rpId: 'evil.test' }, 'verify'],
    ['of the wrong type', { type: 'webauthn.get' }, 'verify'],
    ['with an unknown challenge', { challenge: b64urlEncode('not-a-challenge-we-issued') }, 'challenge'],
  ])('refuses a registration %s', async (_l, regOpts, reason) => {
    const s = setup();
    const o = await registrationOptions(s.deps, 'register', 'b', IP);
    expect(await checkRegistration(s.deps, await s.auth.register(o, regOpts), 'register', 'b')).toEqual({ ok: false, reason });
  });
  it('a challenge only serves its purpose and bind value, once', async () => {
    const s = setup();
    const o = await registrationOptions(s.deps, 'register', 'b', IP);
    const reg = await s.auth.register(o);
    expect(await checkRegistration(s.deps, reg, 'add-passkey', 'b')).toEqual({ ok: false, reason: 'challenge' });
    const o2 = await registrationOptions(s.deps, 'register', 'b', IP);
    const reg2 = await s.auth.register(o2);
    expect(await checkRegistration(s.deps, reg2, 'register', 'other-bind')).toEqual({ ok: false, reason: 'challenge' });
    // Both were consumed by the failed attempts.
    expect(await checkRegistration(s.deps, reg2, 'register', 'b')).toEqual({ ok: false, reason: 'challenge' });
  });
  it('rejects malformed responses without touching the challenge store', async () => {
    const s = setup();
    for (const r of [null, 'x', {}, { id: 'a', rawId: 'b', type: 'public-key', response: {} }, { id: 'a', rawId: 'a', type: 'x', response: {} },
      { id: 'a+', rawId: 'a+', type: 'public-key', response: { clientDataJSON: 'x', attestationObject: 'y' } },
      { id: 'a', rawId: 'a', type: 'public-key', response: { clientDataJSON: b64urlEncode('{}'), attestationObject: 'y' } }]) {
      expect(await checkRegistration(s.deps, r, 'register', 'b')).toEqual({ ok: false, reason: 'malformed' });
    }
    expect(s.state.callCount('takeChallenge')).toBe(0);
  });
});

describe('authentication', () => {
  it('options: a stateless challenge (nothing stored), UV required, no allowCredentials in any state (review R-3, R-7)', async () => {
    const s = await enrolled();
    const putsBefore = s.state.callCount('putChallenge');
    const o = await authenticationOptions(s.deps, 'consent', 'bind-c', IP);
    expect(o.rpId).toBe('bridge.test');
    expect(o.userVerification).toBe('required');
    expect(o.allowCredentials).toEqual([]);
    expect(o.challenge).toMatch(/^[A-Za-z0-9_-]{75}$/);
    expect(s.state.callCount('putChallenge')).toBe(putsBefore);
    expect(s.state.challenges).toHaveLength(0);
    expect(await verifyStatelessChallenge(s.deps, o.challenge, 'consent', 'bind-c')).toBe(true);
    expect(await verifyStatelessChallenge(s.deps, o.challenge, 'login', 'bind-c')).toBe(false);
    expect(await verifyStatelessChallenge(s.deps, o.challenge, 'consent', 'bind-x')).toBe(false);
    // Before any passkey is enrolled the options look the same (no enrollment oracle).
    const fresh = setup();
    const o2 = await authenticationOptions(fresh.deps, 'login', 'L', IP);
    expect(o2.allowCredentials).toEqual([]);
    expect(Object.keys(o2).sort()).toEqual(Object.keys(o).sort());
    expect(o2.challenge).toMatch(/^[A-Za-z0-9_-]{75}$/);
  });
  it('a challenge expires after 300 s, and its MAC covers version, purpose, expiry, nonce and bind', async () => {
    const s = await enrolled();
    const o = await authenticationOptions(s.deps, 'login', 'L', IP);
    s.clock.advance(299_999);
    expect(await verifyStatelessChallenge(s.deps, o.challenge, 'login', 'L')).toBe(true);
    s.clock.advance(1);
    expect(await verifyStatelessChallenge(s.deps, o.challenge, 'login', 'L')).toBe(false);
    const fresh = await authenticationOptions(s.deps, 'login', 'L', IP);
    const bytes = b64urlDecode(fresh.challenge);
    for (const i of [0, 1, 2, 7, 8, 23, 24, 55]) {
      const tampered = bytes.slice();
      tampered[i] = (tampered[i] ?? 0) ^ 0x01;
      expect(await verifyStatelessChallenge(s.deps, b64urlEncode(tampered), 'login', 'L'), `byte ${i}`).toBe(false);
    }
    expect(await verifyStatelessChallenge(s.deps, b64urlEncode(bytes.slice(0, 55)), 'login', 'L')).toBe(false);
    expect(await verifyStatelessChallenge(s.deps, `${fresh.challenge}A`, 'login', 'L')).toBe(false);
    expect(await verifyStatelessChallenge(s.deps, 'not base64url!', 'login', 'L')).toBe(false);
    // A challenge minted by another deployment (another Durable Object, another key) is not ours.
    const other = setup();
    const foreign = await authenticationOptions(other.deps, 'login', 'L', IP);
    expect(await verifyStatelessChallenge(s.deps, foreign.challenge, 'login', 'L')).toBe(false);
  });
  it('the HMAC key is fetched from the Durable Object once per binding', async () => {
    const s = await enrolled();
    for (let i = 0; i < 5; i++) {
      const o = await authenticationOptions(s.deps, 'login', 'L', IP);
      await checkAuthentication(s.deps, await s.auth.assert(o), 'login', 'L', IP);
    }
    expect(s.state.callCount('getChallengeKey')).toBe(1);
  });
  it('a good assertion updates the counter and last use, clears the ipKey’s failures and claims its challenge', async () => {
    const s = await enrolled();
    await s.state.recordFailure('passkey', IP);
    const o = await authenticationOptions(s.deps, 'login', 'L', IP);
    expect(await checkAuthentication(s.deps, await s.auth.assert(o), 'login', 'L', IP)).toEqual({ ok: true, credentialId: s.state.credentials[0]?.id });
    expect(s.state.credentials[0]).toMatchObject({ counter: 1, lastUsedAt: s.clock.now() });
    expect((await s.state.lockoutStatus('passkey', IP)).failures).toBe(0);
    expect(s.state.calls.filter((c) => c.method === 'claimUse')).toEqual([
      { method: 'claimUse', args: ['webauthn', await sha256Hex(o.challenge), CHALLENGE_CLAIM_TTL_SEC] },
    ]);
    expect(await verifyAuthentication(s.deps, await s.auth.assert(await authenticationOptions(s.deps, 'login', 'L', IP)), 'login', 'L', IP)).toBe(true);
  });
  it.each([
    ['without user verification', { userVerified: false }, 'verify'],
    ['from another origin', { origin: 'https://evil.test' }, 'verify'],
    ['for another RP ID', { rpId: 'evil.test' }, 'verify'],
    ['with a tampered signature', { tamperSignature: true }, 'verify'],
    ['with a counter that went backwards (cloned authenticator)', { counter: 0 }, 'verify'],
    ['with a foreign user handle', { userHandle: b64urlEncode(new Uint8Array(32).fill(9)) }, 'user_handle'],
    ['of the wrong type', { type: 'webauthn.create' }, 'verify'],
  ])('refuses an assertion %s and records a failure', async (_l, assertOpts, reason) => {
    const s = await enrolled();
    if (reason === 'verify' && 'counter' in assertOpts) {
      // Move the stored counter forward first so 0 is a regression.
      await s.state.updateCredentialUse(s.state.credentials[0]?.id ?? '', 5);
    }
    const o = await authenticationOptions(s.deps, 'login', 'L', IP);
    expect(await checkAuthentication(s.deps, await s.auth.assert(o, assertOpts), 'login', 'L', IP)).toEqual({ ok: false, reason });
    expect((await s.state.lockoutStatus('passkey', IP)).failures).toBe(1);
  });
  it('refuses an unknown credential and a malformed response', async () => {
    const s = await enrolled();
    const stranger = new SoftAuthenticator({ origin: ORIGIN });
    await stranger.register(await registrationOptions(s.deps, 'add-passkey', 'x', IP));
    const o = await authenticationOptions(s.deps, 'login', 'L', IP);
    expect(await checkAuthentication(s.deps, await stranger.assert({ challenge: o.challenge, rpId: 'bridge.test' }), 'login', 'L', IP)).toEqual({ ok: false, reason: 'credential' });
    expect(await checkAuthentication(s.deps, { id: 'x' }, 'login', 'L', IP)).toEqual({ ok: false, reason: 'malformed' });
  });
  it('a challenge serves only its purpose and bind value; a successful use claims it, so a replay fails', async () => {
    const s = await enrolled();
    const o = await authenticationOptions(s.deps, 'consent', 'handle-A', IP);
    // counter 0, as most synced passkeys report: the signature counter cannot catch a replay, the claim must.
    const a = await s.auth.assert(o, { counter: 0 });
    expect(await checkAuthentication(s.deps, a, 'login', 'handle-A', IP)).toEqual({ ok: false, reason: 'challenge' });
    expect(await checkAuthentication(s.deps, a, 'consent', 'handle-B', IP)).toEqual({ ok: false, reason: 'challenge' });
    // Stateless: those refusals did not consume it (nothing to consume); its own ceremony still succeeds, once.
    expect((await checkAuthentication(s.deps, a, 'consent', 'handle-A', IP)).ok).toBe(true);
    expect(await checkAuthentication(s.deps, a, 'consent', 'handle-A', IP)).toEqual({ ok: false, reason: 'challenge' });
    expect((await s.state.lockoutStatus('passkey', IP)).failures).toBe(0);
  });
  it('of concurrent verifications of one valid assertion exactly one succeeds (the claim is atomic)', async () => {
    const s = await enrolled();
    const o = await authenticationOptions(s.deps, 'login', 'L', IP);
    const a = await s.auth.assert(o, { counter: 0 });
    const results = await Promise.all(Array.from({ length: 8 }, () => checkAuthentication(s.deps, a, 'login', 'L', IP)));
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    expect(results.filter((r) => !r.ok).every((r) => !r.ok && r.reason === 'challenge')).toBe(true);
  });
  const challengeProblems: [string, (issued: string) => string | undefined, 'login' | 'consent'][] = [
    ['an unknown challenge', () => b64urlEncode('a-challenge-nobody-issued'), 'login'],
    ['a challenge of another purpose', () => undefined, 'consent'],
    ['a tampered challenge', (c) => `${c.slice(0, 10)}${c[10] === 'A' ? 'B' : 'A'}${c.slice(11)}`, 'login'],
  ];
  it.each(challengeProblems)('a challenge problem (%s) is refused but is NOT a lockout failure (review R-3)', async (_l, alter, purpose) => {
    const s = await enrolled();
    const o = await authenticationOptions(s.deps, 'login', 'L', IP);
    const altered = alter(o.challenge);
    const a = await s.auth.assert(o, altered === undefined ? {} : { challenge: altered });
    expect(await checkAuthentication(s.deps, a, purpose, 'L', IP)).toEqual({ ok: false, reason: 'challenge' });
    expect((await s.state.lockoutStatus('passkey', IP)).failures).toBe(0);
    expect(s.state.callCount('claimUse')).toBe(0);
  });
  it('an expired challenge is not a lockout failure either, and a missing one (no challenge in clientDataJSON) neither', async () => {
    const s = await enrolled();
    const o = await authenticationOptions(s.deps, 'login', 'L', IP);
    const a = await s.auth.assert(o);
    s.clock.advance(300_001);
    expect(await checkAuthentication(s.deps, a, 'login', 'L', IP)).toEqual({ ok: false, reason: 'challenge' });
    const noChallenge = await s.auth.assert({ challenge: '', rpId: 'bridge.test' });
    expect(await checkAuthentication(s.deps, noChallenge, 'login', 'L', IP)).toEqual({ ok: false, reason: 'challenge' });
    expect((await s.state.lockoutStatus('passkey', IP)).failures).toBe(0);
  });
  it('challenges expire after 300 s', async () => {
    const s = await enrolled();
    const o = await authenticationOptions(s.deps, 'login', 'L', IP);
    const a = await s.auth.assert(o);
    s.clock.advance(300_001);
    expect(await checkAuthentication(s.deps, a, 'login', 'L', IP)).toEqual({ ok: false, reason: 'challenge' });
  });
  it('while locked, even a valid assertion is refused without consuming its challenge; other ipKeys are fine', async () => {
    const s = await enrolled();
    for (let i = 0; i < 5; i++) await s.state.recordFailure('passkey', IP);
    const o = await authenticationOptions(s.deps, 'login', 'L', IP);
    const a = await s.auth.assert(o);
    const out = await checkAuthentication(s.deps, a, 'login', 'L', IP);
    expect(out).toMatchObject({ ok: false, reason: 'locked' });
    expect(s.state.callCount('claimUse')).toBe(0);
    expect(await verifyStatelessChallenge(s.deps, o.challenge, 'login', 'L')).toBe(true);
    const o2 = await authenticationOptions(s.deps, 'login', 'L', 'ipkey-other');
    expect((await checkAuthentication(s.deps, await s.auth.assert(o2), 'login', 'L', 'ipkey-other')).ok).toBe(true);
    s.clock.advance(15 * 60_000 + 1);
    expect((await checkAuthentication(s.deps, a, 'login', 'L', IP)).ok).toBe(false); // challenge expired by now
  });
});

describe('helpers', () => {
  it('clientDataChallenge decodes strictly', () => {
    const cd = (o: unknown): string => b64urlEncode(JSON.stringify(o));
    const c = b64urlEncode(new Uint8Array(32).fill(1));
    expect(clientDataChallenge(cd({ type: 'webauthn.get', challenge: c }))).toBe(c);
    expect(clientDataChallenge(cd({ challenge: 'short' }))).toBeNull();
    expect(clientDataChallenge(cd({ challenge: 'bad+chars/aaaaaaaaaaaaaa' }))).toBeNull();
    expect(clientDataChallenge(cd([1]))).toBeNull();
    expect(clientDataChallenge('not base64url!')).toBeNull();
    expect(clientDataChallenge(b64urlEncode(new Uint8Array([0xff, 0xfe])))).toBeNull();
  });
  it('credentialName strips controls and bidi characters, caps at 64 UTF-16 units and has a dated default', () => {
    expect(credentialName('  Phone\u0000‮  ', 0)).toBe('Phone');
    expect(credentialName('x'.repeat(100), 0)).toHaveLength(64);
    expect(credentialName('😀'.repeat(40), 0)).toBe('😀'.repeat(32));
    expect(credentialName(undefined, Date.UTC(2026, 10, 11, 9, 30))).toBe('Passkey 2026-11-11 09:30 UTC');
    expect(credentialName('​', Date.UTC(2026, 0, 2))).toBe('Passkey 2026-01-02 00:00 UTC');
  });
});
