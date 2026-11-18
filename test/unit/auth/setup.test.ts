// First-time enrollment and recovery (DESIGN §2.3, §2.4; SEC-7, SEC-8).
import { env as workerEnv } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import { oauthHelpers } from '../../../src/auth/provider';
import { sha256Hex } from '../../../src/core/crypto';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import {
  Browser, OWNER_IP, SETUP_TOKEN, STRANGER_IP, callMcp, enrollOwner, harness, issueTokens, login, newAuthenticator, ownerAction,
  ownerHtml, setupOptions,
} from './helpers';

const SETUP_PATHS = ['/setup', '/setup/options', '/setup/verify', '/setup/other'];

/** GET and POST on every /setup* path, with the given token; status and body of each. */
async function allSetupAnswers(b: Browser, token: string): Promise<string[]> {
  const out: string[] = [];
  for (const p of SETUP_PATHS) {
    const g = await b.get(p);
    const pst = await b.postJson(p, { setupToken: token });
    out.push(`GET ${p} ${g.status} ${g.headers.get('Content-Type')}`, `POST ${p} ${pst.status} ${await pst.text()}`);
  }
  return out;
}

/** The answers of an open bridge to a wrong token: what every attempt must look like while enrollment is closed. */
const WRONG_TOKEN_ANSWERS = [
  'GET /setup 200 text/html; charset=utf-8', 'POST /setup 405 {"error":"method_not_allowed"}',
  'GET /setup/options 405 application/json; charset=utf-8', 'POST /setup/options 403 {"error":"invalid_setup_token"}',
  'GET /setup/verify 405 application/json; charset=utf-8', 'POST /setup/verify 403 {"error":"invalid_setup_token"}',
  'GET /setup/other 404 text/plain; charset=utf-8', 'POST /setup/other 404 Not found',
];

describe('open or closed is not observable (review R-7)', () => {
  it('an open bridge answers a wrong token this way', async () => {
    const h = harness();
    expect(await allSetupAnswers(new Browser(h, STRANGER_IP), 'Wr0ng-T0ken-Qp9z-Mx4v-Lk7b-Hn2c-Ds8f')).toEqual(WRONG_TOKEN_ANSWERS);
  });
  it.each([
    ['no SETUP_TOKEN', undefined], ['an empty SETUP_TOKEN', ''], ['a short SETUP_TOKEN', 'Kx7q-Rm2p-W9vz-Ld4n-Hb8s-Tj3y-F'],
    ['a weak (low-entropy) SETUP_TOKEN', 'x'.repeat(48)],
  ])('with %s every attempt, even with that very token, is answered like a wrong token', async (_l, token) => {
    const h = harness({ env: { SETUP_TOKEN: token } });
    expect(await allSetupAnswers(new Browser(h, STRANGER_IP), token ?? 'anything-at-all-0123')).toEqual(WRONG_TOKEN_ANSWERS);
    expect(h.state.credentials).toHaveLength(0);
    expect(h.state.callCount('putChallenge')).toBe(0);
  });
  it('a weak configured token is reported to the owner in the Worker log only', async () => {
    const h = harness({ env: { SETUP_TOKEN: 'x'.repeat(48) } });
    expect(h.cfg.problems).toContain('setup_token_weak');
    await setupOptions(new Browser(h), 'x'.repeat(48));
    expect(h.records().some((r) => r.event === 'setup' && r.reason === 'setup_token_weak')).toBe(true);
  });
  it('after enrollment the consumed token is just a wrong token: same answers, same lockout accounting, same DO calls', async () => {
    const open = harness();
    const closed = harness();
    const b = new Browser(closed);
    expect((await enrollOwner(b, newAuthenticator())).status).toBe(200);
    expect(closed.state.consumedSetupHash).toBe(await sha256Hex(SETUP_TOKEN));
    expect(await allSetupAnswers(new Browser(closed, STRANGER_IP), SETUP_TOKEN)).toEqual(WRONG_TOKEN_ANSWERS);
    expect(await allSetupAnswers(b, SETUP_TOKEN)).toEqual(WRONG_TOKEN_ANSWERS);
    // One attempt each: the open bridge with a wrong token, the closed one with the consumed token.
    const callsOf = async (h: typeof open, token: string): Promise<string[]> => {
      const before = h.state.calls.length;
      await new Browser(h, '203.0.113.77').postJson('/setup/options', { setupToken: token });
      return h.state.calls.slice(before).map((c) => `${c.method}${c.method === 'lockoutStatus' || c.method === 'recordFailure' ? `:${String(c.args[0])}` : ''}`);
    };
    const openCalls = await callsOf(open, 'Wr0ng-T0ken-Qp9z-Mx4v-Lk7b-Hn2c-Ds8f');
    expect(await callsOf(closed, SETUP_TOKEN)).toEqual(openCalls);
    expect(openCalls).toEqual(['getEnrollment', 'lockoutStatus:setup', 'lockoutStatus:setup-global', 'recordFailure:setup', 'recordFailure:setup-global']);
  });
  it('only the documented routes exist (GET /setup, POST /setup/options and /setup/verify)', async () => {
    const h = harness();
    const b = new Browser(h);
    const page = await b.get('/setup');
    expect(page.status).toBe(200);
    expect(page.headers.get('Content-Security-Policy')).toContain("script-src 'nonce-");
    expect(await page.text()).toContain('data-page="setup"');
    expect((await b.postJson('/setup', {})).status).toBe(405);
    expect((await b.get('/setup/options')).status).toBe(405);
    expect((await b.get('/setup/other')).status).toBe(404);
    // GET /setup touches no state at all.
    expect(h.state.calls).toHaveLength(0);
  });
});

describe('the setup token (SEC-7, SEC-8)', () => {
  it('a wrong token is refused generically and counts against the caller’s ipKey', async () => {
    const h = harness();
    const b = new Browser(h, STRANGER_IP);
    for (const setupToken of ['wrong', `${SETUP_TOKEN}x`, SETUP_TOKEN.slice(0, -1), 42, null]) {
      const res = await b.postJson('/setup/options', { setupToken });
      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({ error: 'invalid_setup_token' });
    }
    const failures = (scope: string): number => h.state.calls.filter((c) => c.method === 'recordFailure' && c.args[0] === scope).length;
    expect(failures('setup')).toBe(5);
    expect(failures('setup-global')).toBe(5);   // each failure also counts against the global budget (review R-6)
    expect(h.state.challenges).toHaveLength(0);
    // The fifth failure locked this ipKey.
    expect((await b.postJson('/setup/options', { setupToken: '' })).status).toBe(429);
  });
  it('an IPv6 attacker is one address group per /56 (review R-6): every /64 of it shares the lockout', async () => {
    const h = harness();
    for (let i = 0; i < 5; i++) expect((await setupOptions(new Browser(h, `2001:db8:7:${i}::1`), `wrong-${i}`)).status).toBe(403);
    expect((await setupOptions(new Browser(h, '2001:db8:7:ff::9'))).status).toBe(429);
    expect((await setupOptions(new Browser(h, '2001:db8:7:100::1'))).status).toBe(200);   // the next /56
  });
  it('5 failures in 60 min lock that ipKey for 60 min, even with the right token; other addresses are unaffected', async () => {
    const h = harness();
    const attacker = new Browser(h, STRANGER_IP);
    for (let i = 0; i < 5; i++) expect((await setupOptions(attacker, `wrong-${i}`)).status).toBe(403);
    const locked = await setupOptions(attacker);
    expect(locked.status).toBe(429);
    expect(Number(locked.headers.get('Retry-After'))).toBeGreaterThan(3500);
    expect((await attacker.postJson('/setup/verify', { setupToken: SETUP_TOKEN, response: {} })).status).toBe(429);
    // The owner elsewhere enrolls normally.
    expect((await enrollOwner(new Browser(h, OWNER_IP), newAuthenticator())).status).toBe(200);
  });
  it('the lock expires after 60 minutes', async () => {
    const h = harness();
    const attacker = new Browser(h, STRANGER_IP);
    for (let i = 0; i < 5; i++) await setupOptions(attacker, `wrong-${i}`);
    h.clock.advance(60 * 60_000 + 1);
    expect((await setupOptions(attacker)).status).toBe(200);
  });
  it('a global budget bounds guessing from any number of addresses: 50 failures / 60 min pause setup for 60 min (review R-6)', async () => {
    const h = harness();
    // 50 failures from 10 different address groups (5 each, each group then locked on its own).
    for (let g = 0; g < 10; g++) {
      for (let i = 0; i < 5; i++) expect((await setupOptions(new Browser(h, `198.18.${g}.1`), `guess-${g}-${i}`)).status).toBe(403);
    }
    // Now a fresh address — even with the right token — is refused without its token being checked or counted.
    const fresh = new Browser(h, '198.18.200.1');
    const paused = await setupOptions(fresh);
    expect(paused.status).toBe(429);
    expect(await paused.json()).toEqual({ error: 'setup_locked', retryAfterSec: 3600 });
    expect(paused.headers.get('Retry-After')).toBe('3600');
    expect((await fresh.postJson('/setup/verify', { setupToken: SETUP_TOKEN, response: {} })).status).toBe(429);
    expect(h.state.calls.filter((c) => c.method === 'recordFailure').length).toBe(100);
    // The pause ends by itself after 60 minutes ...
    h.clock.advance(60 * 60_000);
    expect((await setupOptions(fresh)).status).toBe(200);
  });
  it('the owner escapes a paused setup at once by setting a new SETUP_TOKEN (the budget is per configured token)', async () => {
    const clock = new FakeClock(Date.now());
    const state = new FakeState({ now: clock.now });
    const h1 = harness({ clock, state });
    for (let g = 0; g < 10; g++) {
      for (let i = 0; i < 5; i++) await setupOptions(new Browser(h1, `198.18.${g}.1`), `guess-${g}-${i}`);
    }
    expect((await setupOptions(new Browser(h1, '198.18.200.1'))).status).toBe(429);
    const rotated = 'Nb5t-Wq8r-Ze3y-Pk6u-Fm9i-Xc2o-Lv7a-Hd4s';
    const h2 = harness({ clock, state, env: { SETUP_TOKEN: rotated } });
    expect((await enrollOwner(new Browser(h2, '198.18.200.1'), newAuthenticator(), { token: rotated })).status).toBe(200);
  });
  it('the global pause looks the same while enrollment is closed (no open/closed oracle through it)', async () => {
    const h = harness({ env: { SETUP_TOKEN: undefined } });
    for (let g = 0; g < 10; g++) {
      for (let i = 0; i < 5; i++) expect((await setupOptions(new Browser(h, `198.18.${g}.1`), `guess-${g}-${i}`)).status).toBe(403);
    }
    const paused = await setupOptions(new Browser(h, '198.18.200.1'), 'anything-at-all-0123');
    expect(paused.status).toBe(429);
    expect(await paused.json()).toEqual({ error: 'setup_locked', retryAfterSec: 3600 });
  });
  it('near-miss tokens of the same length are refused (the compare is timingSafeEqualStr, HMAC of both sides)', async () => {
    const h = harness();
    const first = `X${SETUP_TOKEN.slice(1)}`;
    const last = `${SETUP_TOKEN.slice(0, -1)}X`;
    expect((await setupOptions(new Browser(h), first)).status).toBe(403);
    expect((await setupOptions(new Browser(h), last)).status).toBe(403);
  });
  it('requires application/json and our Origin on both POST endpoints, without recording failures', async () => {
    const h = harness();
    const b = new Browser(h);
    for (const path of ['/setup/options', '/setup/verify']) {
      expect((await b.postJson(path, { setupToken: SETUP_TOKEN }, { contentType: 'text/plain' })).status).toBe(400);
      expect((await b.postJson(path, { setupToken: SETUP_TOKEN }, { origin: 'https://evil.test' })).status).toBe(403);
      expect((await b.postJson(path, { setupToken: SETUP_TOKEN }, { origin: null })).status).toBe(403);
    }
    expect(h.state.callCount('recordFailure')).toBe(0);
    expect(h.state.callCount('putChallenge')).toBe(0);
  });
});

describe('registration', () => {
  it('stores a register challenge bound to the setup hash and asks for a resident key with user verification', async () => {
    const h = harness();
    const res = await setupOptions(new Browser(h));
    expect(res.status).toBe(200);
    const { options } = (await res.json()) as { options: { challenge: string; rp: { id: string }; authenticatorSelection: Record<string, unknown>; attestation: string; user: { id: string } } };
    expect(options.rp.id).toBe('bridge.test');
    expect(options.authenticatorSelection).toMatchObject({ residentKey: 'required', userVerification: 'required' });
    expect(options.attestation).toBe('none');
    expect(options.user.id).toBe(h.state.webauthnUserId);
    const stored = h.state.challenges.find((c) => c.challenge === options.challenge);
    expect(stored).toMatchObject({ purpose: 'register', bind: await sha256Hex(SETUP_TOKEN) });
  });
  it.each([
    ['without user verification', { userVerified: false }],
    ['from another origin', { origin: 'https://evil.test' }],
    ['for another RP ID', { rpId: 'evil.test' }],
    ['with an unknown challenge', { challenge: 'Y2hhbGxlbmdlLW5vdC1pc3N1ZWQtYnktdGhlLWJyaWRnZQ' }],
    ['of the wrong ceremony type', { type: 'webauthn.get' }],
  ])('refuses a registration %s and enrolls nothing', async (_label, regOpts) => {
    const h = harness();
    const b = new Browser(h);
    const auth = newAuthenticator();
    const { options } = (await (await setupOptions(b)).json()) as { options: Parameters<typeof auth.register>[0] };
    const res = await b.postJson('/setup/verify', { setupToken: SETUP_TOKEN, response: await auth.register(options, regOpts) });
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'registration_failed' });
    expect(h.state.credentials).toHaveLength(0);
    expect(h.state.consumedSetupHash).toBeNull();
    expect(b.cookies.has('__Host-owner')).toBe(false);
  });
  it('a registration challenge is single use: a failed verification burns it', async () => {
    const h = harness();
    const b = new Browser(h);
    const { options } = (await (await setupOptions(b)).json()) as { options: Parameters<ReturnType<typeof newAuthenticator>['register']>[0] };
    const noUv = await newAuthenticator().register(options, { userVerified: false });
    expect((await b.postJson('/setup/verify', { setupToken: SETUP_TOKEN, response: noUv })).status).toBe(400);
    const good = await newAuthenticator().register(options);
    const again = await b.postJson('/setup/verify', { setupToken: SETUP_TOKEN, response: good });
    expect(again.status).toBe(400);
    expect(h.state.credentials).toHaveLength(0);
    // A malformed response never reaches the challenge store.
    const fresh = (await (await setupOptions(b)).json()) as { options: Parameters<ReturnType<typeof newAuthenticator>['register']>[0] };
    const reg = await newAuthenticator().register(fresh.options);
    expect((await b.postJson('/setup/verify', { setupToken: SETUP_TOKEN, response: { ...reg, rawId: 'x' } })).status).toBe(400);
    expect((await b.postJson('/setup/verify', { setupToken: SETUP_TOKEN, response: reg })).status).toBe(200);
  });
  it('success: one credential, a fresh owner session, connection disarmed, redirect to the Security page', async () => {
    const h = harness();
    await h.state.armConnect(h.clock.now() + 600_000);
    const b = new Browser(h);
    const res = await enrollOwner(b, newAuthenticator(), { name: 'My \u0007laptop‮' });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ redirectTo: '/owner/security?notice=enrolled' });
    expect(res.headers.getSetCookie()[0]).toMatch(/^__Host-owner=[A-Za-z0-9_-]{43}; HttpOnly; Secure; SameSite=Strict; Path=\/; Max-Age=600$/);
    expect(h.state.credentials).toHaveLength(1);
    expect(h.state.credentials[0]?.name).toBe('My laptop');
    expect(h.state.connectArmedUntil).toBeNull();
    const html = await ownerHtml(b);
    expect(html).toContain('Only one passkey is enrolled');
    // The landing page the redirect names: the notice, and the place to add the second passkey it asks for.
    const landing = await ownerHtml(b, '/owner/security?notice=enrolled');
    expect(landing).toContain('id="notice"');
    expect(landing).toContain('Add a second passkey now');
    expect(landing).toContain('id="passkeys"');
    expect(landing).toContain('Add a passkey');
  });
  it('a failed grant clean-up lands on the page that has the "Revoke all grants" button the notice names', async () => {
    // The KV listing of grants fails while the owner enrolls, so the clean-up fails; the enrollment itself stands.
    let down = true;
    const kv = new Proxy(workerEnv.OAUTH_KV, {
      get(target, prop) {
        if (prop === 'list' && down) return () => { throw new Error('kv unavailable'); };
        const v: unknown = Reflect.get(target, prop);
        return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(target) : v;
      },
    });
    const h = harness({ kv });
    const b = new Browser(h);
    const res = await enrollOwner(b, newAuthenticator());
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ redirectTo: '/owner/security?notice=revoke-failed' });
    expect(h.state.credentials).toHaveLength(1);
    down = false;   // the store is back: the page the owner is sent to lists the grants
    const landing = await ownerHtml(b, '/owner/security?notice=revoke-failed');
    expect(landing).toContain('click “Revoke all grants” below');
    expect(landing).toContain('>Revoke all grants<');
  });
  it('of two concurrent verifications exactly one succeeds', async () => {
    const h = harness();
    const b1 = new Browser(h);
    const b2 = new Browser(h);
    const a1 = newAuthenticator();
    const a2 = newAuthenticator();
    const o1 = (await (await setupOptions(b1)).json()) as { options: Parameters<typeof a1.register>[0] };
    const o2 = (await (await setupOptions(b2)).json()) as { options: Parameters<typeof a2.register>[0] };
    const reg1 = await a1.register(o1.options);
    const reg2 = await a2.register(o2.options);
    const [r1, r2] = await Promise.all([
      b1.postJson('/setup/verify', { setupToken: SETUP_TOKEN, response: reg1 }),
      b2.postJson('/setup/verify', { setupToken: SETUP_TOKEN, response: reg2 }),
    ]);
    expect([r1.status, r2.status].sort()).toEqual([200, 409]);
    const loser = r1.status === 409 ? r1 : r2;
    expect(await loser.json()).toEqual({ error: 'setup_consumed' });
    expect(h.state.credentials).toHaveLength(1);
  });
});

describe('recovery with a new SETUP_TOKEN (§2.4, SEC-8)', () => {
  it('replaces every passkey, deletes owner sessions, disarms and revokes every grant', async () => {
    const clock = new FakeClock(Date.now());
    const state = new FakeState({ now: clock.now });
    const h1 = harness({ clock, state });
    const { owner, tokens } = await issueTokens(h1);
    expect((await callMcp(h1, tokens.access_token)).status).toBe(200);
    await ownerAction(owner.browser, 'connect-arm');
    expect(state.sessions.size).toBe(1);

    // The owner lost the passkey; break-glass through the Cloudflare account: a new SETUP_TOKEN.
    const newToken = 'Rc7v-Yh3k-Tm9w-Bs2q-Jd6x-Gn4p-Uf8z-Ka5e';
    const h2 = harness({ clock, state, env: { SETUP_TOKEN: newToken } });
    const rescuer = new Browser(h2);
    const newAuth = newAuthenticator();
    const res = await enrollOwner(rescuer, newAuth, { token: newToken, name: 'New phone' });
    expect(res.status).toBe(200);
    expect(state.credentials.map((c) => c.name)).toEqual(['New phone']);
    expect(state.connectArmedUntil).toBeNull();
    expect(state.consumedSetupHash).toBe(await sha256Hex(newToken));
    // Old session dead, old grant revoked, old passkey useless.
    const oldSession = new Browser(h2);
    for (const [k, v] of owner.browser.cookies) oldSession.cookies.set(k, v);
    expect((await oldSession.get('/owner')).status).toBe(303);
    expect((await oauthHelpers(h2.deps).listUserGrants('owner')).items).toHaveLength(0);
    expect((await callMcp(h2, tokens.access_token)).status).toBe(401);
    const oldCredential = owner.auth.credentials[0]?.id ?? '';
    expect((await login(new Browser(h2), owner.auth, { credentialId: oldCredential })).status).toBe(403);
    // The new passkey works, and enrollment is closed again: both tokens are just wrong tokens now (review R-7).
    expect((await login(new Browser(h2), newAuth)).status).toBe(200);
    expect((await setupOptions(new Browser(h2), SETUP_TOKEN)).status).toBe(403);
    expect((await setupOptions(new Browser(h2), newToken)).status).toBe(403);
    // The enrollment transaction itself invalidated every earlier grant (P-2): the epoch moved past the old grant.
    expect(state.grantsNotBefore).toBeGreaterThan(0);
  });
});

// Workers forbid generating random values in the global scope (workerd refuses to start the Worker with "Disallowed
// operation called within global scope"), but the unit-test runtime does not enforce that, so scan the source: the
// closed-state comparand must be created on first use inside a request, never at module load.
declare global {
  interface ImportMeta {
    glob(pattern: string, options: { query: '?raw'; import: 'default'; eager: true }): Record<string, string>;
  }
}

describe('Worker start-up (global scope)', () => {
  it('src/auth/setup.ts creates no random value at module load', () => {
    const raw = import.meta.glob('/src/auth/setup.ts', { query: '?raw', import: 'default', eager: true });
    const src = Object.values(raw)[0] ?? '';
    expect(src).toContain('closedComparandValue');
    // A column-0 declaration (module scope) that calls randomToken() / crypto.getRandomValues().
    expect(src).not.toMatch(/^(?:export\s+)?(?:const|let|var)\s[^\n]*(?:randomToken|getRandomValues|randomUUID)\(/m);
  });
});
