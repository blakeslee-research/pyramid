// /authorize and /authorize/decision (DESIGN §2.1; SEC-4, SEC-5, SEC-6, SEC-45, SEC-50; consent phishing).
import { afterEach, describe, expect, it, vi } from 'vitest';
import { NOT_ARMED_MESSAGE } from '../../../src/auth/authorize';
import { ipKey } from '../../../src/auth/ip';
import { verifyStatelessChallenge } from '../../../src/auth/passkey';
import { oauthHelpers } from '../../../src/auth/provider';
import { sha256Hex } from '../../../src/core/crypto';
import { htmlEscape } from '../../../src/core/http';
import {
  Browser, CIMD_CLIENT_ID, CLAUDE_CALLBACK, CLAUDE_COM_CALLBACK, ORIGIN, OWNER_IP, RESOURCE, STRANGER_IP, approveFlow,
  authorizeUrl, callMcp, connectedOwner, decide, exchangeCode, grantIdOf, harness, newAuthenticator, openConsent, ownerAction, pkce,
  tokenRequest, type Harness, type Owner, type Tokens,
} from './helpers';

afterEach(() => {
  vi.restoreAllMocks();
});

async function page(owner: Owner, p: Parameters<typeof authorizeUrl>[0] | Record<string, never> = {}): Promise<Awaited<ReturnType<typeof openConsent>>> {
  const { challenge } = await pkce();
  return openConsent(owner.browser, authorizeUrl({ clientId: owner.client.clientId, challenge, ...p }));
}

function expectLocalError(p: Awaited<ReturnType<typeof openConsent>>, status: number): void {
  expect(p.status).toBe(status);
  expect(p.res.headers.get('Location')).toBeNull();
  expect(p.res.headers.get('Content-Type')).toContain('text/html');
  expect(p.res.headers.getSetCookie()).toEqual([]);
  expect(p.handle).toBe('');
}

/** Opens the consent page and approves it with a valid passkey assertion; returns the decision response. */
async function approveWithPasskey(owner: Owner, browser: Browser = owner.browser): Promise<Response> {
  const { challenge } = await pkce();
  const p = await openConsent(browser, authorizeUrl({ clientId: owner.client.clientId, challenge }));
  expect(p.status).toBe(200);
  return decide(browser, p.handle, 'approve', await owner.auth.assert(p.options));
}

describe('connect arming (SEC-45, consent phishing; review R-5)', () => {
  it('a valid request gets the consent page whether or not the connection is armed; approving unarmed is refused after the passkey', async () => {
    const h = harness();
    const owner = await connectedOwner(h, { arm: false });
    const p = await page(owner);
    expect(p.status).toBe(200);
    expect(p.html).not.toContain(htmlEscape(NOT_ARMED_MESSAGE));
    const res = await decide(owner.browser, p.handle, 'approve', await owner.auth.assert(p.options));
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'not_armed', message: NOT_ARMED_MESSAGE });
    // Only a successful, fresh assertion learns this: the passkey check passed (no failure recorded).
    expect((await h.state.lockoutStatus('passkey', await ipKey(OWNER_IP))).failures).toBe(0);
    expect(h.state.callCount('takeConnectArmForGrant')).toBe(1);
    expect(h.state.challenges).toHaveLength(0);
  });
  it('the unauthenticated answers do not depend on the arming, for valid and invalid requests alike', async () => {
    const h = harness();
    const owner = await connectedOwner(h, { arm: false });
    const stranger = new Browser(h, STRANGER_IP);
    const probe = async (): Promise<string[]> => {
      const out: string[] = [];
      for (const url of [
        authorizeUrl({ clientId: owner.client.clientId, challenge: (await pkce()).challenge }), // valid
        `${ORIGIN}/authorize`,                                                                    // no parameters
        authorizeUrl({ clientId: 'not-the-client' }),
        authorizeUrl({ clientId: owner.client.clientId, method: 'plain' }),
      ]) {
        const res = await stranger.get(url);
        const html = await res.text();
        out.push(`${res.status} ${/<h1>([^<]*)<\/h1>/.exec(html)?.[1] ?? ''} ${/class="warn">([^<]*)</.exec(html)?.[1] ?? ''}`);
      }
      return out;
    };
    const unarmed = await probe();
    expect((await ownerAction(owner.browser, 'connect-arm')).status).toBe(303);
    expect(await probe()).toEqual(unarmed);
    // A wrong assertion is refused the same way armed or not (only a successful one reaches the arming).
    const bad = async (): Promise<[number, unknown]> => {
      const p = await openConsent(stranger, authorizeUrl({ clientId: owner.client.clientId, challenge: (await pkce()).challenge }));
      const res = await decide(stranger, p.handle, 'approve', await owner.auth.assert(p.options, { tamperSignature: true }));
      return [res.status, await res.json()];
    };
    const armedBad = await bad();
    await ownerAction(owner.browser, 'connect-disarm');
    expect(await bad()).toEqual(armedBad);
    expect(armedBad).toEqual([403, { error: 'invalid_assertion' }]);
  });
  it('the window closes after 10 minutes', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    h.clock.advance(600_001);
    const res = await approveWithPasskey(owner);
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'not_armed', message: NOT_ARMED_MESSAGE });
  });
  it('approve consumes the arming: the next approval needs a new arming', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    await approveFlow(owner);
    expect(h.state.connectArmedUntil).toBeNull();
    const res = await approveWithPasskey(owner);
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'not_armed', message: NOT_ARMED_MESSAGE });
  });
  it('a decision without the browser-binding cookie consumes nothing: not the challenge, not the handle, not the arming', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const p = await page(owner);
    const assertion = await owner.auth.assert(p.options, { counter: 0 });
    const cookieless = new Browser(h, OWNER_IP);   // same address, but not the browser that opened the page
    const before = h.state.calls.length;
    for (const decision of ['approve', 'deny']) {
      const res = await decide(cookieless, p.handle, decision, decision === 'approve' ? assertion : undefined);
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: 'invalid_handle' });
    }
    expect(h.state.calls.slice(before).map((c) => c.method).filter((m) => m !== 'getControl')).toEqual([]);
    expect(h.state.connectArmedUntil).not.toBeNull();
    // The owner's own browser then approves with the very same assertion.
    expect((await decide(owner.browser, p.handle, 'approve', assertion)).status).toBe(200);
  });
  it('deny returns access_denied to the client and does not consume the arming', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const p = await page(owner, { clientId: owner.client.clientId, state: 'deny-state' });
    expect(p.status).toBe(200);
    const res = await decide(owner.browser, p.handle, 'deny');
    expect(res.status).toBe(200);
    const { redirectTo } = (await res.json()) as { redirectTo: string };
    const u = new URL(redirectTo);
    expect(`${u.origin}${u.pathname}`).toBe(CLAUDE_CALLBACK);
    expect(u.searchParams.get('error')).toBe('access_denied');
    expect(u.searchParams.get('state')).toBe('deny-state');
    expect(u.searchParams.get('iss')).toBe(ORIGIN);
    expect(u.searchParams.get('code')).toBeNull();
    expect(h.state.callCount('takeConnectArmForGrant')).toBe(0);
    expect(h.state.connectArmedUntil).not.toBeNull();
    expect((await page(owner)).status).toBe(200);
    // The handle is single use.
    expect((await decide(owner.browser, p.handle, 'deny')).status).toBe(400);
  });
  it('an arming that lapses between the page and the approval is refused (403 not_armed) after the passkey check', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    h.clock.advance(590_000);
    const p = await page(owner);
    expect(p.status).toBe(200);
    const assertion = await owner.auth.assert(p.options);
    h.clock.advance(20_000); // arming expired, challenge only 20 s old
    const res = await decide(owner.browser, p.handle, 'approve', assertion);
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'not_armed', message: NOT_ARMED_MESSAGE });
    expect(h.state.callCount('takeConnectArmForGrant')).toBe(1);
  });
  it('with no passkey enrolled a valid request still gets the same consent page (review R-7), and nothing can approve it', async () => {
    const h = harness();
    await h.state.armConnect(h.clock.now() + 600_000);
    const client = await oauthHelpers(h.deps).createClient({ redirectUris: [CLAUDE_CALLBACK], clientName: 'Claude' });
    await h.state.setOAuthClientId(client.clientId);
    const b = new Browser(h);
    const p = await openConsent(b, authorizeUrl({ clientId: client.clientId, challenge: (await pkce()).challenge }));
    expect(p.status).toBe(200);
    expect(p.options.allowCredentials).toEqual([]);
    // Any authenticator's assertion: no credential is enrolled, so it is unknown.
    const someone = newAuthenticator();
    await someone.register({
      rp: { id: 'bridge.test', name: 'x' }, user: { id: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', name: 'u', displayName: 'u' },
      challenge: 'AAAAAAAAAAAAAAAAAAAAAA', pubKeyCredParams: [],
    });
    const res = await decide(b, p.handle, 'approve', await someone.assert(p.options));
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'invalid_assertion' });
    expect(h.state.connectArmedUntil).not.toBeNull();
  });
});

describe('client pin before parseAuthRequest (SEC-4)', () => {
  it('own mode: a foreign, missing or repeated client_id gets a local error page', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const other = await oauthHelpers(h.deps).createClient({ redirectUris: [CLAUDE_CALLBACK], clientName: 'Other' });
    const urls = [
      authorizeUrl({ clientId: other.clientId }),
      authorizeUrl({ clientId: 'nope' }),
      authorizeUrl({ clientId: CIMD_CLIENT_ID }),
      authorizeUrl({ clientId: owner.client.clientId, extra: [['client_id', owner.client.clientId]] }),
      `${ORIGIN}/authorize?response_type=code&redirect_uri=${encodeURIComponent(CLAUDE_CALLBACK)}`,
    ];
    for (const url of urls) expectLocalError(await openConsent(owner.browser, url), 400);
    expect(h.state.connectArmedUntil).not.toBeNull();
  });
  it('own mode without an OAuth client refuses every client_id', async () => {
    const h = harness();
    const owner = await connectedOwner(h, { createClient: false });
    expectLocalError(await openConsent(owner.browser, authorizeUrl({ clientId: 'anything' })), 400);
  });
  it('cimd mode: a foreign client_id URL causes zero outbound fetches', async () => {
    const h = harness({ env: { OAUTH_CLIENT_MODE: 'cimd' } });
    const owner = await connectedOwner(h, { createClient: false });
    const spy = vi.spyOn(globalThis, 'fetch');
    for (const clientId of ['https://evil.test/oauth/client', 'https://claude.ai/oauth/other', `${CIMD_CLIENT_ID}?x=1`, `${CIMD_CLIENT_ID}/`]) {
      expectLocalError(await openConsent(owner.browser, authorizeUrl({ clientId })), 400);
    }
    expect(spy).not.toHaveBeenCalled();
  });
  it('cimd mode: Claude’s client id runs the whole flow as a public PKCE client', async () => {
    const h = harness({ env: { OAUTH_CLIENT_MODE: 'cimd' } });
    const owner = await connectedOwner(h, { createClient: false });
    const doc = {
      client_id: CIMD_CLIENT_ID, client_name: 'Claude', redirect_uris: [CLAUDE_CALLBACK, CLAUDE_COM_CALLBACK],
      grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'none',
    };
    const fetched: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = input instanceof Request ? input.url : String(input);
      fetched.push(url);
      if (url !== CIMD_CLIENT_ID) throw new Error(`unexpected fetch ${url}`);
      return new Response(JSON.stringify(doc), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
    });
    const cimdOwner: Owner = { ...owner, client: { clientId: CIMD_CLIENT_ID, clientSecret: '' } };
    const p = await page(cimdOwner);
    expect(p.status).toBe(200);
    expect(p.html).toContain('claude.ai');
    const a = await approveFlow(cimdOwner);
    const res = await tokenRequest(h, {
      grant_type: 'authorization_code', code: a.code, code_verifier: a.verifier, redirect_uri: CLAUDE_CALLBACK, resource: RESOURCE, client_id: CIMD_CLIENT_ID,
    });
    expect(res.status).toBe(200);
    const tokens = (await res.json()) as Tokens;
    expect((await callMcp(h, tokens.access_token)).status).toBe(200);
    expect(h.mcpCalls[0]?.auth).toMatchObject({ clientId: CIMD_CLIENT_ID, scope: ['mcp'] });
    expect(new Set(fetched)).toEqual(new Set([CIMD_CLIENT_ID]));
  });
});

describe('PKCE and redirect URI (SEC-5)', () => {
  it('requires S256 PKCE, also for the confidential client', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const { challenge } = await pkce();
    const bad = [
      { challenge: null, method: null },
      { challenge: null },
      { challenge, method: 'plain' },
      { challenge, method: null },
      { challenge: 'short', method: 'S256' },
      { challenge: `${challenge}x`, method: 'S256' },
    ];
    for (const b of bad) expectLocalError(await openConsent(owner.browser, authorizeUrl({ clientId: owner.client.clientId, ...b })), 400);
    expect((await openConsent(owner.browser, authorizeUrl({ clientId: owner.client.clientId, challenge }))).status).toBe(200);
  });
  it('requires an exact registered redirect URI; both Claude callbacks are registered', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    for (const redirectUri of [
      'https://evil.test/api/mcp/auth_callback', `${CLAUDE_CALLBACK}/`, `${CLAUDE_CALLBACK}?x=1`, 'https://claude.ai/api/mcp/other',
      'http://claude.ai/api/mcp/auth_callback', 'https://CLAUDE.ai/api/mcp/auth_callback', null,
    ]) {
      expectLocalError(await page(owner, { clientId: owner.client.clientId, redirectUri }), 400);
    }
    expect((await page(owner, { clientId: owner.client.clientId, redirectUri: CLAUDE_COM_CALLBACK })).status).toBe(200);
    const a = await approveFlow(owner, { redirectUri: CLAUDE_COM_CALLBACK });
    expect(a.redirectTo.startsWith(`${CLAUDE_COM_CALLBACK}?`)).toBe(true);
    expect((await exchangeCode(h, owner.client, a, { redirect_uri: CLAUDE_COM_CALLBACK })).status).toBe(200);
  });
  it('the code cannot be redeemed with another redirect_uri or verifier', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const a = await approveFlow(owner);
    const res = await exchangeCode(h, owner.client, a, { redirect_uri: CLAUDE_COM_CALLBACK });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: 'invalid_grant' });
  });
});

describe('the consent page', () => {
  it('shows client name, redirect host and the warning, binds a handle cookie and sets the strict CSP', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const p = await page(owner);
    expect(p.status).toBe(200);
    expect(p.html).toContain('Approve only if you started this connection from your own Claude a moment ago.');
    expect(p.html).toContain('<dd>Claude</dd>');
    expect(p.html).toContain('<strong>claude.ai</strong>');
    expect(p.html).toContain('never remembered');
    const cookies = p.res.headers.getSetCookie();
    expect(cookies).toHaveLength(1);
    expect(cookies[0]).toMatch(/^__Host-oauth-consent-[0-9a-f]{16}=[0-9a-f]{64}; Path=\/; Secure; HttpOnly; SameSite=Lax; Max-Age=600$/);
    const csp = p.res.headers.get('Content-Security-Policy') ?? '';
    const nonce = /script-src 'nonce-([A-Za-z0-9_-]+)'/.exec(csp)?.[1];
    expect(nonce).toBeDefined();
    expect(csp).toContain("frame-ancestors 'none'");
    expect(p.html).toContain(`<script nonce="${nonce}">`);
    expect(p.res.headers.get('X-Frame-Options')).toBe('DENY');
    // The WebAuthn challenge is stateless (nothing stored), purpose consent, bound to sha256(handle), valid 300 s.
    expect(h.state.challenges).toHaveLength(0);
    const bind = await sha256Hex(p.handle);
    expect(await verifyStatelessChallenge(h.deps, p.options.challenge, 'consent', bind)).toBe(true);
    expect(await verifyStatelessChallenge(h.deps, p.options.challenge, 'login', bind)).toBe(false);
    h.clock.advance(300_000);
    expect(await verifyStatelessChallenge(h.deps, p.options.challenge, 'consent', bind)).toBe(false);
    expect(p.options.userVerification).toBe('required');
    // Discoverable credentials only: no credential ids are listed to whoever opens the page (review R-7).
    expect(p.options.allowCredentials).toEqual([]);
    expect(p.html).not.toMatch(/Armed until/);
  });
  it('escapes a hostile client name end to end', async () => {
    const h = harness();
    const owner = await connectedOwner(h, { createClient: false });
    const evil = await oauthHelpers(h.deps).createClient({ redirectUris: [CLAUDE_CALLBACK], clientName: '<script>alert(1)</script>"\'<img src=x onerror=alert(2)>' });
    await h.state.setOAuthClientId(evil.clientId);
    const p = await openConsent(owner.browser, authorizeUrl({ clientId: evil.clientId, challenge: (await pkce()).challenge, scope: '<b>x</b> mcp' }));
    expect(p.status).toBe(200);
    expect(p.html).not.toContain('<script>alert');
    expect(p.html).not.toContain('<img src=x');
    expect(p.html).not.toContain('<b>x</b>');
    expect(p.html).toContain('&lt;script&gt;alert(1)&lt;&#x2F;script&gt;');
  });
});

describe('approval needs a fresh UV passkey assertion bound to this consent (SEC-6)', () => {
  async function attempt(h: Harness, owner: Owner, assertOpts: Parameters<Owner['auth']['assert']>[1]): Promise<Response> {
    const p = await page(owner);
    return decide(owner.browser, p.handle, 'approve', await owner.auth.assert(p.options, assertOpts));
  }
  it.each([
    ['without user verification', { userVerified: false }],
    ['from another origin', { origin: 'https://evil.test' }],
    ['for another RP ID', { rpId: 'evil.test' }],
    ['with a tampered signature', { tamperSignature: true }],
    ['with a foreign user handle', { userHandle: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }],
    ['of the wrong ceremony type', { type: 'webauthn.create' }],
  ])('refuses an assertion %s, records a failure and keeps the arming', async (_label, opts) => {
    const h = harness();
    const owner = await connectedOwner(h);
    const res = await attempt(h, owner, opts);
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'invalid_assertion' });
    expect(h.state.callCount('recordFailure')).toBe(1);
    expect(h.state.callCount('takeConnectArmForGrant')).toBe(0);
    expect(h.state.connectArmedUntil).not.toBeNull();
  });
  it('refuses an assertion with an unknown challenge without recording a lockout failure (review R-3) and keeps the arming', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const res = await attempt(h, owner, { challenge: 'Y2hhbGxlbmdlLW5vdC1pc3N1ZWQtYnktdGhlLWJyaWRnZQ' });
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'invalid_assertion' });
    expect(h.state.callCount('recordFailure')).toBe(0);
    expect(h.state.callCount('takeConnectArmForGrant')).toBe(0);
    expect(h.state.connectArmedUntil).not.toBeNull();
  });
  it('refuses a missing or malformed assertion', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const p = await page(owner);
    for (const assertion of [undefined, null, 'x', { id: 'a' }, { ...(await owner.auth.assert(p.options)), rawId: 'other' }]) {
      const res = await decide(owner.browser, p.handle, 'approve', assertion);
      expect(res.status).toBe(403);
    }
    expect(h.state.connectArmedUntil).not.toBeNull();
  });
  it('a challenge is single use: replaying an assertion on a new consent fails', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const p1 = await page(owner);
    const first = await owner.auth.assert(p1.options);
    expect((await decide(owner.browser, p1.handle, 'approve', first)).status).toBe(200);
    await ownerAction(owner.browser, 'connect-arm');
    const p2 = await page(owner);
    const res = await decide(owner.browser, p2.handle, 'approve', first);
    expect(res.status).toBe(403);
    expect(h.state.connectArmedUntil).not.toBeNull();
  });
  it('an assertion made for one consent cannot approve another (bind = sha256(handle)), and is single use on its own', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const pA = await page(owner);
    const pB = await page(owner);
    const forA = await owner.auth.assert(pA.options, { counter: 0 });
    expect((await decide(owner.browser, pB.handle, 'approve', forA)).status).toBe(403);
    // Stateless challenges: the failed attempt consumed nothing (and B's handle and the arming are intact) ...
    expect(h.state.connectArmedUntil).not.toBeNull();
    expect((await decide(owner.browser, pA.handle, 'approve', forA)).status).toBe(200);
    // ... and once it approved A, the same assertion is refused everywhere (claimed): B stays unapproved.
    await ownerAction(owner.browser, 'connect-arm');
    expect((await decide(owner.browser, pB.handle, 'approve', forA)).status).toBe(403);
    expect((await decide(owner.browser, pA.handle, 'approve', forA)).status).toBe(400);   // A's handle is used up
  });
  it('of two concurrent approvals with one assertion exactly one gets a code', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const p = await page(owner);
    const a = await owner.auth.assert(p.options, { counter: 0 });
    const [r1, r2] = await Promise.all([decide(owner.browser, p.handle, 'approve', a), decide(owner.browser, p.handle, 'approve', a)]);
    expect([r1.status, r2.status].filter((s) => s === 200)).toHaveLength(1);
    expect((await oauthHelpers(h.deps).listUserGrants('owner')).items.filter((g) => g.clientId === owner.client.clientId).length).toBeLessThanOrEqual(1);
  });
  it('challenges expire after 300 s', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const p = await page(owner);
    const a = await owner.auth.assert(p.options);
    h.clock.advance(300_001);
    expect((await decide(owner.browser, p.handle, 'approve', a)).status).toBe(403);
  });
  it('grants exactly ["mcp"], whatever scope was requested, and never remembers consent', async () => {
    for (const scope of [null, '', 'offline_access', 'admin mcp offline_access']) {
      const h = harness();
      const owner = await connectedOwner(h);
      const a = await approveFlow(owner, { scope });
      const res = await exchangeCode(h, owner.client, a);
      expect(res.status).toBe(200);
      expect(((await res.json()) as Tokens).scope).toBe('mcp');
      const grant = (await oauthHelpers(h.deps).listUserGrants('owner')).items.find((g) => g.id === grantIdOf(a.code));
      expect(grant?.scope).toEqual(['mcp']);
      // A second authorization shows the page again with a fresh challenge: nothing was remembered.
      await ownerAction(owner.browser, 'connect-arm');
      const again = await page(owner);
      expect(again.status).toBe(200);
      expect(h.seen.join('\n')).not.toContain('__Host-oauth-approvals');
    }
  });
  it('a consent handle only works in the browser that opened it', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const p = await page(owner);
    const elsewhere = new Browser(h, OWNER_IP);
    expect((await decide(elsewhere, p.handle, 'deny')).status).toBe(400);
    const res = await decide(elsewhere, p.handle, 'approve', await owner.auth.assert(p.options));
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'invalid_handle' });
  });
});

describe('per-IP passkey lockout on consent (SEC-7)', () => {
  it('5 failures lock that ipKey for 15 minutes, even for a valid assertion; other addresses are unaffected', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const attacker = new Browser(h, STRANGER_IP);
    for (let i = 0; i < 5; i++) {
      const p = await openConsent(attacker, authorizeUrl({ clientId: owner.client.clientId, challenge: (await pkce()).challenge }));
      expect((await decide(attacker, p.handle, 'approve', await owner.auth.assert(p.options, { tamperSignature: true }))).status).toBe(403);
    }
    const p = await openConsent(attacker, authorizeUrl({ clientId: owner.client.clientId, challenge: (await pkce()).challenge }));
    const locked = await decide(attacker, p.handle, 'approve', await owner.auth.assert(p.options));
    expect(locked.status).toBe(429);
    expect(Number(locked.headers.get('Retry-After'))).toBeGreaterThan(800);
    expect(h.state.connectArmedUntil).not.toBeNull();
    // The owner, elsewhere, is not locked out.
    expect((await approveFlow(owner)).code).toMatch(/^owner:/);
    h.clock.advance(15 * 60_000 + 1);
    // The lock has expired: a valid assertion from that address passes the passkey check again and is refused only
    // because the owner's approval consumed the arming.
    const again = await openConsent(attacker, authorizeUrl({ clientId: owner.client.clientId }));
    expect(again.status).toBe(200);
    const res = await decide(attacker, again.handle, 'approve', await owner.auth.assert(again.options));
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'not_armed', message: NOT_ARMED_MESSAGE });
  });
});

describe('/authorize/decision request gate (SEC-50)', () => {
  it.each([
    ['text/plain', 'text/plain', ORIGIN, 400],
    ['a form', 'application/x-www-form-urlencoded', ORIGIN, 400],
    ['a foreign Origin', 'application/json', 'https://evil.test', 403],
    ['a missing Origin', 'application/json', null, 403],
    ['a claude.ai Origin', 'application/json', 'https://claude.ai', 403],
  ])('refuses %s without changing any state', async (_label, contentType, origin, status) => {
    const h = harness();
    const owner = await connectedOwner(h);
    const p = await page(owner);
    const assertion = await owner.auth.assert(p.options);
    const before = h.state.calls.length;
    const res = await decide(owner.browser, p.handle, 'approve', assertion, { contentType, origin });
    expect(res.status).toBe(status);
    // Nothing was read or changed: no lockout, challenge claim, arming or grant call.
    expect(h.state.calls.slice(before).map((c) => c.method).filter((m) => m !== 'getControl')).toEqual([]);
    // The real request still works afterwards.
    expect((await decide(owner.browser, p.handle, 'approve', assertion)).status).toBe(200);
  }, 20_000);
  it('refuses oversized, malformed and ill-shaped bodies', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const p = await page(owner);
    const big = await owner.browser.postJson('/authorize/decision', null, { raw: JSON.stringify({ handle: p.handle, decision: 'deny', pad: 'x'.repeat(17_000) }) });
    expect(big.status).toBe(400);
    expect((await owner.browser.postJson('/authorize/decision', null, { raw: '{not json' })).status).toBe(400);
    expect((await owner.browser.postJson('/authorize/decision', null, { raw: '[]' })).status).toBe(400);
    expect((await decide(owner.browser, p.handle, 'maybe')).status).toBe(400);
    expect((await decide(owner.browser, '<script>', 'deny')).status).toBe(400);
    expect(h.state.callCount('takeConnectArmForGrant')).toBe(0);
    expect(h.state.connectArmedUntil).not.toBeNull();
  }, 20_000);
  it('only GET /authorize and POST /authorize/decision exist', async () => {
    const h = harness();
    const b = new Browser(h);
    expect((await b.postJson('/authorize', {})).status).toBe(405);
    expect((await b.get('/authorize/decision')).status).toBe(405);
    expect((await b.get('/authorize/other')).status).toBe(404);
  });
});

describe('IP allowlist never applies to /authorize (SEC-13)', () => {
  it('serves the consent page to any address', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const stranger = new Browser(h, STRANGER_IP);
    for (const [k, v] of owner.browser.cookies) stranger.cookies.set(k, v);
    expect((await openConsent(stranger, authorizeUrl({ clientId: owner.client.clientId, challenge: (await pkce()).challenge }))).status).toBe(200);
    expect((await openConsent(new Browser(h, null), authorizeUrl({ clientId: owner.client.clientId, challenge: (await pkce()).challenge }))).status).toBe(200);
  });
});
