// Owner session and CSRF (DESIGN §5.1, SEC-9).
import { describe, expect, it } from 'vitest';
import {
  SESSION_COOKIE, clearSessionCookie, createOwnerSession, endOwnerSession, issueActionToken, readOwnerSession, readSessionToken,
  verifyActionToken, verifyCsrf,
} from '../../../src/auth/session';
import { sha256Hex } from '../../../src/core/crypto';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { createTestDeps } from '../../fakes/test-deps';
import { Browser, csrfFrom, enrollOwner, harness, login, newAuthenticator, ownerHtml } from './helpers';

const ORIGIN = 'https://bridge.test';

function setup() {
  const clock = new FakeClock(Date.UTC(2026, 10, 11, 12));
  const state = new FakeState({ now: clock.now });
  return { ...createTestDeps({ state, now: clock.now }), clock };
}

function withCookie(cookie: string, origin: string | null = ORIGIN): Request {
  const headers = new Headers({ Cookie: cookie });
  if (origin !== null) headers.set('Origin', origin);
  return new Request(`${ORIGIN}/owner`, { headers });
}

function tokenOf(setCookie: string): string {
  return /^__Host-owner=([^;]+);/.exec(setCookie)?.[1] ?? '';
}

describe('the session cookie', () => {
  it('is __Host-owner, HttpOnly, Secure, SameSite=Strict, Path=/, Max-Age=600 with 32 random bytes', async () => {
    const s = setup();
    const { setCookie } = await createOwnerSession(s.deps);
    expect(setCookie).toMatch(/^__Host-owner=[A-Za-z0-9_-]{43}; HttpOnly; Secure; SameSite=Strict; Path=\/; Max-Age=600$/);
    expect(SESSION_COOKIE).toBe('__Host-owner');
    expect(clearSessionCookie()).toBe('__Host-owner=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0');
    const b = await createOwnerSession(s.deps);
    expect(tokenOf(b.setCookie)).not.toBe(tokenOf(setCookie));
  });
  it('only hashes are stored in the Durable Object', async () => {
    const s = setup();
    const { setCookie, csrf } = await createOwnerSession(s.deps);
    const token = tokenOf(setCookie);
    const stored = [...s.state.sessions.entries()];
    expect(stored).toEqual([[await sha256Hex(token), { csrfHash: await sha256Hex(csrf), expiresAt: s.clock.now() + 600_000 }]]);
    expect(JSON.stringify(s.state.calls)).not.toContain(token);
    expect(JSON.stringify(s.state.calls)).not.toContain(csrf);
  });
});

describe('readOwnerSession', () => {
  it('returns the session and its derived CSRF token for a valid cookie', async () => {
    const s = setup();
    const { setCookie, csrf } = await createOwnerSession(s.deps);
    const session = await readOwnerSession(withCookie(`a=b; ${SESSION_COOKIE}=${tokenOf(setCookie)}; c=d`), s.deps);
    expect(session).toMatchObject({ csrf, tokenHash: await sha256Hex(tokenOf(setCookie)), expiresAt: s.clock.now() + 600_000 });
  });
  it('rejects unknown, malformed, duplicated and look-alike cookies', async () => {
    const s = setup();
    const { setCookie } = await createOwnerSession(s.deps);
    const token = tokenOf(setCookie);
    for (const cookie of [
      '', `${SESSION_COOKIE}=${'A'.repeat(43)}`, `${SESSION_COOKIE}=${token}x`, `${SESSION_COOKIE}="${token}"`,
      `${SESSION_COOKIE}=${token}; ${SESSION_COOKIE}=${token}`, `owner=${token}`, `__host-owner=${token}`, `__Host-owner2=${token}`,
    ]) {
      expect(await readOwnerSession(withCookie(cookie), s.deps)).toBeNull();
    }
    expect(readSessionToken(new Request(ORIGIN))).toBeNull();
  });
  it('expires after 600 s (not sliding)', async () => {
    const s = setup();
    const { setCookie } = await createOwnerSession(s.deps);
    const req = withCookie(`${SESSION_COOKIE}=${tokenOf(setCookie)}`);
    s.clock.advance(599_000);
    expect(await readOwnerSession(req, s.deps)).not.toBeNull();
    s.clock.advance(1_000);
    expect(await readOwnerSession(req, s.deps)).toBeNull();
  });
  it('treats a stored CSRF hash that does not match the token as no session', async () => {
    const s = setup();
    const { setCookie } = await createOwnerSession(s.deps);
    const tokenHash = await sha256Hex(tokenOf(setCookie));
    const entry = s.state.sessions.get(tokenHash);
    if (entry) entry.csrfHash = await sha256Hex('something else');
    expect(await readOwnerSession(withCookie(`${SESSION_COOKIE}=${tokenOf(setCookie)}`), s.deps)).toBeNull();
  });
  it('logout deletes the session', async () => {
    const s = setup();
    const { setCookie } = await createOwnerSession(s.deps);
    const req = withCookie(`${SESSION_COOKIE}=${tokenOf(setCookie)}`);
    await endOwnerSession(req, s.deps);
    expect(await readOwnerSession(req, s.deps)).toBeNull();
    expect(s.state.sessions.size).toBe(0);
  });
});

describe('verifyCsrf', () => {
  it('needs the session’s token, our Origin, and a session', async () => {
    const s = setup();
    const { setCookie, csrf } = await createOwnerSession(s.deps);
    const cookie = `${SESSION_COOKIE}=${tokenOf(setCookie)}`;
    const session = await readOwnerSession(withCookie(cookie), s.deps);
    expect(await verifyCsrf(csrf, session, withCookie(cookie), s.deps)).toBe(true);
    expect(await verifyCsrf(`${csrf.slice(0, -1)}${csrf.endsWith('A') ? 'B' : 'A'}`, session, withCookie(cookie), s.deps)).toBe(false);
    expect(await verifyCsrf(undefined, session, withCookie(cookie), s.deps)).toBe(false);
    expect(await verifyCsrf('', session, withCookie(cookie), s.deps)).toBe(false);
    expect(await verifyCsrf(csrf, session, withCookie(cookie, 'https://evil.test'), s.deps)).toBe(false);
    expect(await verifyCsrf(csrf, session, withCookie(cookie, null), s.deps)).toBe(false);
    expect(await verifyCsrf(csrf, null, withCookie(cookie), s.deps)).toBe(false);
    // Another session's CSRF token does not work.
    const other = await createOwnerSession(s.deps);
    expect(await verifyCsrf(other.csrf, session, withCookie(cookie), s.deps)).toBe(false);
  });
});

describe('owner action tokens (resubmission protection)', () => {
  async function sessionOf(s: ReturnType<typeof setup>): Promise<NonNullable<Awaited<ReturnType<typeof readOwnerSession>>>> {
    const { setCookie } = await createOwnerSession(s.deps);
    const session = await readOwnerSession(withCookie(`${SESSION_COOKIE}=${tokenOf(setCookie)}`), s.deps);
    if (session === null) throw new Error('no session');
    return session;
  }
  it('are a fresh nonce plus a session-bound tag; only this session’s untampered tokens verify', async () => {
    const s = setup();
    const session = await sessionOf(s);
    const a = await issueActionToken(session);
    const b = await issueActionToken(session);
    expect(a).toMatch(/^[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{22}$/);
    expect(b).not.toBe(a);
    expect(await verifyActionToken(a, session)).toBe(true);
    expect(await verifyActionToken(b, session)).toBe(true);
    const other = await sessionOf(s);
    expect(await verifyActionToken(a, other)).toBe(false);
    const [nonce = '', tag = ''] = a.split('.');
    const flip = (x: string): string => `${x.slice(0, -1)}${x.endsWith('A') ? 'B' : 'A'}`;
    for (const bad of [`${flip(nonce)}.${tag}`, `${nonce}.${flip(tag)}`, `${nonce}.${tag}x`, nonce, '', undefined, 42, `${nonce}.${tag}.x`]) {
      expect(await verifyActionToken(bad, session), String(bad)).toBe(false);
    }
  });
  it('the tag key is derived from the session token and is never stored or sent', async () => {
    const s = setup();
    const { setCookie, csrf } = await createOwnerSession(s.deps);
    const session = await readOwnerSession(withCookie(`${SESSION_COOKIE}=${tokenOf(setCookie)}`), s.deps);
    expect(session?.actionKey).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(session?.actionKey).not.toBe(csrf);
    expect(JSON.stringify(s.state.calls)).not.toContain(session?.actionKey ?? '-');
  });
});

describe('fixation resistance through the login flow', () => {
  it('a login never adopts a client-supplied session id and replaces the previous session', async () => {
    const h = harness();
    const b = new Browser(h);
    const auth = newAuthenticator();
    expect((await enrollOwner(b, auth)).status).toBe(200);
    const setupToken = b.cookies.get(SESSION_COOKIE) ?? '';
    // An attacker-chosen value planted in the browser is never accepted or kept.
    const planted = 'P'.repeat(43);
    b.cookies.set(SESSION_COOKIE, planted);
    expect((await b.get('/owner')).status).toBe(303);
    b.cookies.set(SESSION_COOKIE, setupToken);
    const res = await login(b, auth);
    expect(res.status).toBe(200);
    const fresh = b.cookies.get(SESSION_COOKIE) ?? '';
    expect(fresh).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(fresh).not.toBe(setupToken);
    expect(fresh).not.toBe(planted);
    // The session that was presented at login is gone.
    const old = new Browser(h);
    old.cookies.set(SESSION_COOKIE, setupToken);
    expect((await old.get('/owner')).status).toBe(303);
    const html = await ownerHtml(b);
    expect(csrfFrom(html)).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
});
