// The passkey step-up for panel settings changes (src/auth/stepup.ts; plan S2 §3.3, the panel settings integrity rule):
// a challenge bound to the change hash, single use, the same relying party, origin and user-verification rules as sign-in,
// the same per-IP lockout; a sign-in challenge never verifies a step-up and a step-up challenge never signs in.
import type { AuthenticationResponseJSON, PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/server';
import { describe, expect, it } from 'vitest';
import { LIMITS } from '../../../src/core/limits';
import { readOwnerSession, type OwnerSession } from '../../../src/auth/session';
import {
  STEPUP_BIND_PREFIX, parseStepUpField, stepUpBind, stepUpOptions, stepUpProof, verifyStepUp, type StepUpProof,
} from '../../../src/auth/stepup';
import { Browser, ORIGIN, OWNER_IP, enrollOwner, harness, loginOptions, newAuthenticator, type Harness } from './helpers';

const HASH_A = 'a'.repeat(64);
const HASH_B = 'b'.repeat(64);
const IP_KEY = 'ip-key-of-the-owner';

async function signedIn(): Promise<{ h: Harness; b: Browser; auth: ReturnType<typeof newAuthenticator>; session: OwnerSession }> {
  const h = harness();
  const b = new Browser(h, OWNER_IP);
  const auth = newAuthenticator();
  expect((await enrollOwner(b, auth)).status).toBe(200);
  const session = await readOwnerSession(new Request(`${ORIGIN}/owner`, { headers: { Cookie: b.cookieHeader() } }), h.deps);
  if (session === null) throw new Error('no session');
  return { h, b, auth, session };
}

/** Options for `hash`, answered by the authenticator: a proof as owner.ts builds it (lockout key from the request). */
async function proofFor(t: Awaited<ReturnType<typeof signedIn>>, hash: string, o: Parameters<typeof t.auth.assert>[1] = {}): Promise<StepUpProof> {
  const options = await stepUpOptions(t.h.deps, t.session, hash, IP_KEY);
  const assertion = await t.auth.assert(options, o);
  return stepUpProof({ challenge: options.challenge, assertion }, IP_KEY);
}

describe('step-up options', () => {
  it('a fresh challenge bound to stepup:<hash>, user verification required, the owner’s passkeys listed, nothing stored', async () => {
    const t = await signedIn();
    const before = t.h.state.challenges.length;
    const o = await stepUpOptions(t.h.deps, t.session, HASH_A, IP_KEY);
    expect(o.userVerification).toBe('required');
    expect(o.rpId).toBe('bridge.test');
    expect(o.allowCredentials?.map((c) => c.id)).toEqual(t.h.state.credentials.map((c) => c.id));
    expect(o.challenge).toMatch(/^[A-Za-z0-9_-]{60,}$/);
    expect((await stepUpOptions(t.h.deps, t.session, HASH_A, IP_KEY)).challenge).not.toBe(o.challenge);
    expect(t.h.state.challenges.length).toBe(before);   // stateless, as sign-in (no challenge row)
    expect(stepUpBind(HASH_A)).toBe(`${STEPUP_BIND_PREFIX}${HASH_A}`);
  });
  it('only a change hash (64 lowercase hex) is ever put in a bind', async () => {
    const t = await signedIn();
    for (const bad of ['', 'A'.repeat(64), 'a'.repeat(63), 'a'.repeat(65), `${'a'.repeat(63)}g`, 'owner-login', `${HASH_A}\n`]) {
      expect(stepUpBind(bad), bad).toBeNull();
      await expect(stepUpOptions(t.h.deps, t.session, bad, IP_KEY)).rejects.toThrow();
    }
  });
});

describe('verifyStepUp', () => {
  it('accepts a fresh assertion over a challenge for this hash, exactly once', async () => {
    const t = await signedIn();
    const p = await proofFor(t, HASH_A);
    expect(await verifyStepUp(t.h.deps, t.session, HASH_A, p)).toBe(true);
    expect(await verifyStepUp(t.h.deps, t.session, HASH_A, p)).toBe(false);   // single use (claimed after it verified)
  });
  it('a proof for one change hash never verifies another', async () => {
    const t = await signedIn();
    const p = await proofFor(t, HASH_A);
    expect(await verifyStepUp(t.h.deps, t.session, HASH_B, p)).toBe(false);
    // ...and that refusal did not spend it for its own hash.
    expect(await verifyStepUp(t.h.deps, t.session, HASH_A, p)).toBe(true);
  });
  it('a sign-in challenge (bind owner-login) is refused as a step-up', async () => {
    const t = await signedIn();
    const res = await loginOptions(t.b);
    const { options } = (await res.json()) as { options: PublicKeyCredentialRequestOptionsJSON };
    const assertion = await t.auth.assert(options);
    expect(await verifyStepUp(t.h.deps, t.session, HASH_A, stepUpProof({ challenge: options.challenge, assertion }, IP_KEY))).toBe(false);
    // The same assertion still signs in where it belongs.
    expect((await t.b.postJson('/owner/login/verify', { response: assertion })).status).toBe(200);
  });
  it('a step-up challenge is refused at the sign-in endpoint', async () => {
    const t = await signedIn();
    const options = await stepUpOptions(t.h.deps, t.session, HASH_A, IP_KEY);
    const assertion = await t.auth.assert(options);
    const res = await new Browser(t.h, OWNER_IP).postJson('/owner/login/verify', { response: assertion });
    expect(res.status).toBe(403);
    expect(res.headers.getSetCookie().some((c) => c.startsWith('__Host-owner=') && !c.includes('Max-Age=0'))).toBe(false);
  });
  it('the same relying-party rules as sign-in: no user verification, another origin or a bad signature are refused', async () => {
    const t = await signedIn();
    for (const o of [{ userVerified: false }, { origin: 'https://evil.test' }, { tamperSignature: true }, { rpId: 'evil.test' }]) {
      expect(await verifyStepUp(t.h.deps, t.session, HASH_A, await proofFor(t, HASH_A, o)), JSON.stringify(o)).toBe(false);
    }
  });
  it('expires with every other challenge (300 s)', async () => {
    const t = await signedIn();
    const p = await proofFor(t, HASH_A);
    t.h.clock.advance(LIMITS.challengeTtlSec * 1000 + 1);
    expect(await verifyStepUp(t.h.deps, t.session, HASH_A, p)).toBe(false);
  });
  it('failures count on the passkey lockout of the caller; while locked even a valid proof is refused', async () => {
    const t = await signedIn();
    for (let i = 0; i < 5; i++) expect(await verifyStepUp(t.h.deps, t.session, HASH_A, await proofFor(t, HASH_A, { tamperSignature: true }))).toBe(false);
    expect((await t.h.state.lockoutStatus('passkey', IP_KEY)).locked).toBe(true);
    expect(await verifyStepUp(t.h.deps, t.session, HASH_A, await proofFor(t, HASH_A))).toBe(false);
    // Another address is not locked out.
    const other = await stepUpOptions(t.h.deps, t.session, HASH_A, 'another-ip');
    const ok = stepUpProof({ challenge: other.challenge, assertion: await t.auth.assert(other) }, 'another-ip');
    expect(await verifyStepUp(t.h.deps, t.session, HASH_A, ok)).toBe(true);
  });
  it('the lockout key travels in the proof; a fifth argument that disagrees refuses', async () => {
    const t = await signedIn();
    const p = await proofFor(t, HASH_A);
    expect(await verifyStepUp(t.h.deps, t.session, HASH_A, p, 'someone-else')).toBe(false);
    expect(await verifyStepUp(t.h.deps, t.session, HASH_A, { ...p, ipKey: '' })).toBe(false);
    expect(await verifyStepUp(t.h.deps, t.session, HASH_A, p, IP_KEY)).toBe(true);
  });
  it('the challenge the form names must be the one the authenticator signed', async () => {
    const t = await signedIn();
    const p1 = await proofFor(t, HASH_A);
    const p2 = await proofFor(t, HASH_A);
    expect(await verifyStepUp(t.h.deps, t.session, HASH_A, { ...p1, challenge: p2.challenge })).toBe(false);
  });
  it('malformed proofs are refused without a throw', async () => {
    const t = await signedIn();
    const p = await proofFor(t, HASH_A);
    const bad: unknown[] = [
      null, {}, { ...p, challenge: 'x' }, { ...p, assertion: null }, { ...p, assertion: { response: {} } },
      { ...p, assertion: { ...p.assertion, response: { ...p.assertion.response, clientDataJSON: '!!' } } },
    ];
    for (const x of bad) expect(await verifyStepUp(t.h.deps, t.session, HASH_A, x as StepUpProof)).toBe(false);
    expect(await verifyStepUp(t.h.deps, t.session, 'nothex', p)).toBe(false);
  });
});

describe('parseStepUpField', () => {
  const assertion = { id: 'abc', rawId: 'abc', type: 'public-key', response: {}, clientExtensionResults: {} } as unknown as AuthenticationResponseJSON;
  it('reads the challenge and the assertion only; an ipKey in the form never reaches the proof', () => {
    const raw = JSON.stringify({ challenge: 'c'.repeat(40), assertion, ipKey: 'forged' });
    const parsed = parseStepUpField(raw, 4000);
    expect(parsed).toEqual({ challenge: 'c'.repeat(40), assertion });
    expect(Object.keys(parsed ?? {})).toEqual(['challenge', 'assertion']);
    expect(stepUpProof(parsed!, 'server').ipKey).toBe('server');
  });
  it('null when absent, too long, not JSON or of the wrong shape', () => {
    for (const raw of [null, '', 'x', '[]', 'null', JSON.stringify({ challenge: 1, assertion }), JSON.stringify({ challenge: 'c'.repeat(40) }),
      JSON.stringify({ challenge: 'c'.repeat(40), assertion: [] }), JSON.stringify({ challenge: 'c'.repeat(40), assertion }).padEnd(5000, ' ')]) {
      expect(parseStepUpField(raw, 4000), String(raw).slice(0, 40)).toBeNull();
    }
  });
});
