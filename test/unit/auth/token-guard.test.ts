// /token pre-handler (DESIGN §9.10; SEC-11, SEC-12, SEC-56, SEC-57; review R-2, P-2).
import { env as workerEnv } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import { ISSUED_TOKEN_RE } from '../../../src/auth/edge';
import { CODE_CLAIM_TTL_SEC, TOKEN_BODY_MAX, guardToken, readGrantFacts } from '../../../src/auth/token-guard';
import { oauthHelpers } from '../../../src/auth/provider';
import { sha256Hex } from '../../../src/core/crypto';
import { createTestDeps } from '../../fakes/test-deps';
import {
  CIMD_CLIENT_ID, CLAUDE_CALLBACK, ORIGIN, RESOURCE, approveFlow, basicAuth, callMcp, connectedOwner, exchangeCode, grantIdOf,
  harness, issueTokens, ownerAction, refreshTokens, tokenRequest, type Tokens,
} from './helpers';

const CODE = `owner:${'G'.repeat(16)}:${'s'.repeat(32)}`;

function tokenReq(form: Record<string, string> | string, headers: Record<string, string> = {}): Request {
  return new Request(`${ORIGIN}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...headers },
    body: typeof form === 'string' ? form : new URLSearchParams(form).toString(),
  });
}

function depsWithClient(clientId = 'client-1', env: Parameters<typeof createTestDeps>[0] = {}) {
  const t = createTestDeps({ ...env, env: { OAUTH_KV: workerEnv.OAUTH_KV, ...env.env } });
  t.state.oauthClientId = clientId;
  return t;
}

/**
 * A real grant + code in KV, issued by the real provider exactly as /authorize/decision issues it (stamp in props
 * and metadata); the client is pinned in the fake DO. `exists()` tells whether the grant survives.
 */
async function realCode(t: ReturnType<typeof depsWithClient>, o: { grantedAt?: number; clientId?: string } = {}): Promise<{ code: string; grantId: string; clientId: string; exists: () => Promise<boolean> }> {
  const api = oauthHelpers(t.deps);
  let clientId = o.clientId;
  if (clientId === undefined) {
    clientId = (await api.createClient({ redirectUris: [CLAUDE_CALLBACK], clientName: 'Claude' })).clientId;
    t.state.oauthClientId = clientId;
  }
  const grantedAt = o.grantedAt ?? t.deps.now();
  const { redirectTo } = await api.completeAuthorization({
    request: {
      responseType: 'code', clientId, redirectUri: CLAUDE_CALLBACK, scope: ['mcp'], state: 's',
      codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', codeChallengeMethod: 'S256', resource: RESOURCE,
    },
    userId: 'owner', metadata: { grantedAt }, scope: ['mcp'], props: { v: 1, grantedAt },
    revokeExistingGrants: false,
  });
  const code = new URL(redirectTo).searchParams.get('code') ?? '';
  const exists = async (): Promise<boolean> => (await api.listUserGrants('owner')).items.some((g) => g.id === grantIdOf(code));
  return { code, grantId: grantIdOf(code), clientId, exists };
}

function codeReq(clientId: string, code: string, extra: Record<string, string> = {}): Request {
  return tokenReq({ grant_type: 'authorization_code', client_id: clientId, code, ...extra });
}

async function statusOf(r: Awaited<ReturnType<typeof guardToken>>): Promise<[number, unknown]> {
  if (!('response' in r)) return [0, null];
  return [r.response.status, await r.response.json()];
}

describe('request shape (step 1)', () => {
  it('requires a form body', async () => {
    const t = depsWithClient();
    for (const ct of ['application/json', 'text/plain', 'multipart/form-data; boundary=x']) {
      expect(await statusOf(await guardToken(tokenReq({ grant_type: 'refresh_token', client_id: 'client-1' }, { 'Content-Type': ct }), t.deps)))
        .toEqual([400, { error: 'invalid_request' }]);
    }
    const noCt = new Request(`${ORIGIN}/token`, { method: 'POST', body: new TextEncoder().encode('grant_type=refresh_token&client_id=client-1') });
    expect(noCt.headers.get('Content-Type')).toBeNull();
    expect((await statusOf(await guardToken(noCt, t.deps)))[0]).toBe(400);
    expect(t.state.callCount('claimOnce')).toBe(0);
  });
  it('caps the body at 8 KiB', async () => {
    const t = depsWithClient();
    const big = `client_id=client-1&grant_type=refresh_token&refresh_token=${'x'.repeat(TOKEN_BODY_MAX)}`;
    expect(await statusOf(await guardToken(tokenReq(big), t.deps))).toEqual([400, { error: 'invalid_request' }]);
  });
  it('rejects repeated single-valued parameters', async () => {
    const t = depsWithClient();
    expect((await statusOf(await guardToken(tokenReq(`client_id=client-1&grant_type=authorization_code&code=${CODE}&code=${CODE}`), t.deps)))[0]).toBe(400);
    expect((await statusOf(await guardToken(tokenReq('client_id=client-1&client_id=client-1&grant_type=refresh_token'), t.deps)))[0]).toBe(400);
  });
});

describe('client-id pin (step 2, SEC-12)', () => {
  it('own mode: only the active client id, from the form or Basic', async () => {
    const t = depsWithClient('client-1');
    const pass = await guardToken(tokenReq({ grant_type: 'refresh_token', client_id: 'client-1' }), t.deps);
    expect('forward' in pass).toBe(true);
    const basic = await guardToken(tokenReq({ grant_type: 'refresh_token' }, { Authorization: basicAuth('client-1', 'secret') }), t.deps);
    expect('forward' in basic).toBe(true);
    for (const r of [
      tokenReq({ grant_type: 'refresh_token', client_id: 'client-2' }),
      tokenReq({ grant_type: 'refresh_token' }, { Authorization: basicAuth('client-2', 'secret') }),
      tokenReq({ grant_type: 'refresh_token', client_id: 'client-2' }, { Authorization: basicAuth('client-1', 'secret') }),
      tokenReq({ grant_type: 'refresh_token' }),
      tokenReq({ grant_type: 'refresh_token' }, { Authorization: 'Basic !!!' }),
      tokenReq({ grant_type: 'refresh_token' }, { Authorization: `Basic ${btoa('no-colon')}` }),
      tokenReq({ grant_type: 'refresh_token', client_id: CIMD_CLIENT_ID }),
    ]) {
      expect(await statusOf(await guardToken(r, t.deps))).toEqual([401, { error: 'invalid_client' }]);
    }
    const challenged = await guardToken(tokenReq({ grant_type: 'refresh_token' }, { Authorization: basicAuth('client-2', 'x') }), t.deps);
    expect('response' in challenged && challenged.response.headers.get('WWW-Authenticate')).toBe('Basic realm="OAuth"');
    expect(t.records().filter((r) => r.event === 'auth_reject' && r.reason === 'client_pin')).toHaveLength(5);
    expect(t.records().filter((r) => r.event === 'auth_reject' && r.reason === 'basic_malformed')).toHaveLength(2);
  });
  it('own mode without an active client refuses everyone', async () => {
    const t = createTestDeps({ env: { OAUTH_KV: workerEnv.OAUTH_KV } });
    expect((await statusOf(await guardToken(tokenReq({ grant_type: 'refresh_token', client_id: 'anything' }), t.deps)))[0]).toBe(401);
  });
  it('uses the control state the edge guard loaded when given', async () => {
    const t = depsWithClient('client-1');
    const control = { ...(await t.state.getControl()), oauthClientId: 'client-9' };
    const before = t.state.callCount('getControl');
    expect('forward' in (await guardToken(tokenReq({ grant_type: 'refresh_token', client_id: 'client-9' }), t.deps, { control }))).toBe(true);
    expect(t.state.callCount('getControl')).toBe(before);
  });
  it('cimd mode: only the allowlisted client id; an assertion issuer counts when client_id is absent', async () => {
    const t = createTestDeps({ env: { OAUTH_KV: workerEnv.OAUTH_KV, OAUTH_CLIENT_MODE: 'cimd' } });
    expect('forward' in (await guardToken(tokenReq({ grant_type: 'refresh_token', client_id: CIMD_CLIENT_ID }), t.deps))).toBe(true);
    expect((await statusOf(await guardToken(tokenReq({ grant_type: 'refresh_token', client_id: 'https://evil.test/cimd' }), t.deps)))[0]).toBe(401);
    const jwt = (iss: string): string => `${btoa('{"alg":"ES256"}')}.${btoa(JSON.stringify({ iss })).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_')}.sig`;
    expect('forward' in (await guardToken(tokenReq({ grant_type: 'refresh_token', client_assertion: jwt(CIMD_CLIENT_ID), client_assertion_type: 'x' }), t.deps))).toBe(true);
    expect((await statusOf(await guardToken(tokenReq({ grant_type: 'refresh_token', client_assertion: jwt('https://evil.test/c'), client_assertion_type: 'x' }), t.deps)))[0]).toBe(401);
    expect(t.state.callCount('getControl')).toBe(0);
  });
});

describe('authorization codes (step 3, SEC-11)', () => {
  it('rejects codes that are not ours before claiming anything', async () => {
    const t = depsWithClient();
    for (const code of ['', 'x', 'user:abc:def', 'owner::x', 'owner:a:b:c', `owner:${'a'.repeat(129)}:b`, 'owner:a b:c']) {
      expect(await statusOf(await guardToken(tokenReq({ grant_type: 'authorization_code', client_id: 'client-1', code }), t.deps)))
        .toEqual([400, { error: 'invalid_grant' }]);
    }
    expect(t.state.callCount('claimOnce')).toBe(0);
  });
  it('claims sha256(code) once for 600 s; the second request is invalid_grant and revokes the named grant', async () => {
    const t = depsWithClient();
    const { code, clientId, exists } = await realCode(t);
    const first = await guardToken(codeReq(clientId, code), t.deps);
    expect('forward' in first).toBe(true);
    const claim = t.state.calls.find((c) => c.method === 'claimOnce');
    expect(claim?.args).toEqual(['authcode', await sha256Hex(code), CODE_CLAIM_TTL_SEC]);
    // The forwarded request carries the same bytes.
    if ('forward' in first) {
      expect(new TextDecoder().decode(await first.forward.arrayBuffer()))
        .toBe(new URLSearchParams({ grant_type: 'authorization_code', client_id: clientId, code }).toString());
      await first.after(Response.json({ access_token: 'x' }));
    }
    const second = await guardToken(codeReq(clientId, code), t.deps);
    expect(await statusOf(second)).toEqual([400, { error: 'invalid_grant' }]);
    expect(t.records().some((r) => r.event === 'auth_reject' && r.reason === 'code_replay')).toBe(true);
    expect(await exists()).toBe(false);
  });
  it('after(): releases on a non-200 answer other than invalid_grant; keeps the claim otherwise', async () => {
    const cases: [Response, boolean][] = [
      [new Response('boom', { status: 500 }), true],
      [Response.json({ error: 'invalid_client' }, { status: 401 }), true],
      [Response.json({ error: 'invalid_target' }, { status: 400 }), true],
      [Response.json({ error: 'invalid_request' }, { status: 400 }), true],
      [Response.json({ error: 'invalid_grant' }, { status: 400 }), false],
      [Response.json({ access_token: 'x' }, { status: 200 }), false],
    ];
    for (const [res, released] of cases) {
      const t = depsWithClient();
      const { code, clientId } = await realCode(t);
      const g = await guardToken(codeReq(clientId, code), t.deps);
      if (!('forward' in g)) throw new Error('expected forward');
      await g.after(res);
      expect(t.state.callCount('releaseOnce')).toBe(released ? 1 : 0);
      // The original response body is still readable by the caller.
      expect((await res.text()).length).toBeGreaterThan(0);
      const again = await guardToken(codeReq(clientId, code), t.deps);
      expect('forward' in again).toBe(released);
    }
  });
  it('does not claim for refresh or revocation requests', async () => {
    const t = depsWithClient();
    const r = await guardToken(tokenReq({ grant_type: 'refresh_token', client_id: 'client-1', refresh_token: 'owner:x:y' }), t.deps);
    const v = await guardToken(tokenReq({ client_id: 'client-1', token: 'owner:x:y' }), t.deps);
    expect('forward' in r && 'forward' in v).toBe(true);
    if ('forward' in r) await r.after(new Response(null, { status: 500 }));
    expect(t.state.callCount('claimOnce')).toBe(0);
    expect(t.state.callCount('releaseOnce')).toBe(0);
  });
  it('a replay while the first use is in flight leaves the revocation to it; the first use revokes on completion', async () => {
    const t = depsWithClient();
    const { code, exists } = await realCode(t);
    const first = await guardToken(tokenReq({ grant_type: 'authorization_code', client_id: t.state.oauthClientId ?? '', code }), t.deps);
    if (!('forward' in first)) throw new Error('expected forward');
    const replay = await guardToken(tokenReq({ grant_type: 'authorization_code', client_id: t.state.oauthClientId ?? '', code }), t.deps);
    expect(await statusOf(replay)).toEqual([400, { error: 'invalid_grant' }]);
    expect(await exists()).toBe(true);
    await first.after(Response.json({ access_token: 'x' }));
    expect(await exists()).toBe(false);
  });
  it('a replay after the first use completed revokes immediately', async () => {
    for (const answer of [Response.json({ access_token: 'x' }), Response.json({ error: 'invalid_grant' }, { status: 400 })]) {
      const t = depsWithClient();
      const { code, exists } = await realCode(t);
      const first = await guardToken(tokenReq({ grant_type: 'authorization_code', client_id: t.state.oauthClientId ?? '', code }), t.deps);
      if (!('forward' in first)) throw new Error('expected forward');
      await first.after(answer);
      expect(await exists()).toBe(true);
      expect((await statusOf(await guardToken(tokenReq({ grant_type: 'authorization_code', client_id: t.state.oauthClientId ?? '', code }), t.deps)))[0]).toBe(400);
      expect(await exists()).toBe(false);
    }
  });
  it('a failing claim fails closed', async () => {
    const t = depsWithClient();
    const { code, clientId } = await realCode(t);
    t.state.failNext('claimOnce');
    await expect(guardToken(codeReq(clientId, code), t.deps)).rejects.toThrow();
  });
});

describe('only the genuine code of a grant is claimed or can revoke it (review R-2)', () => {
  it('format-valid fake codes for a real grant are invalid_grant with nothing claimed and nothing revoked, however often', async () => {
    const t = depsWithClient();
    const { grantId, clientId, exists } = await realCode(t);
    for (let i = 0; i < 4; i++) {
      const fake = `owner:${grantId}:${'x'.repeat(31)}${i}`;
      expect(await statusOf(await guardToken(codeReq(clientId, fake), t.deps))).toEqual([400, { error: 'invalid_grant' }]);
      // The very same fake again: still no replay logic, no revocation.
      expect(await statusOf(await guardToken(codeReq(clientId, fake), t.deps))).toEqual([400, { error: 'invalid_grant' }]);
    }
    expect(t.state.callCount('claimOnce')).toBe(0);
    expect(await exists()).toBe(true);
    expect(t.records().filter((r) => r.reason === 'code_mismatch')).toHaveLength(8);
  });
  it('a genuine code presented for another client than its grant’s is invalid_grant, nothing claimed', async () => {
    const t = depsWithClient();
    const { code, exists } = await realCode(t);
    // Pin another client: the code's grant belongs to the first one.
    const other = await oauthHelpers(t.deps).createClient({ redirectUris: [CLAUDE_CALLBACK], clientName: 'Other' });
    t.state.oauthClientId = other.clientId;
    expect(await statusOf(await guardToken(codeReq(other.clientId, code), t.deps))).toEqual([400, { error: 'invalid_grant' }]);
    expect(t.state.callCount('claimOnce')).toBe(0);
    expect(await exists()).toBe(true);
  });
  it('codes of unknown grants, and malformed codes, are invalid_grant before any claim', async () => {
    const t = depsWithClient();
    for (const code of [CODE, `owner:${'G'.repeat(16)}:${'s'.repeat(31)}`, `owner:${'G'.repeat(15)}:${'s'.repeat(32)}`, `other:${'G'.repeat(16)}:${'s'.repeat(32)}`]) {
      expect(await statusOf(await guardToken(codeReq('client-1', code), t.deps))).toEqual([400, { error: 'invalid_grant' }]);
    }
    expect(t.state.callCount('claimOnce')).toBe(0);
  });
  it('fails closed when the grant record cannot be read or parsed: invalid_grant, nothing claimed, nothing revoked', async () => {
    const t = depsWithClient();
    const { code, grantId, clientId, exists } = await realCode(t);
    const key = `grant:owner:${grantId}`;
    const original = await workerEnv.OAUTH_KV.get(key);
    const throwing = new Proxy(workerEnv.OAUTH_KV, {
      get(target, prop, receiver) {
        if (prop === 'get') return async () => { throw new Error('KV unavailable'); };
        const v = Reflect.get(target, prop, receiver) as unknown;
        return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(target) : v;
      },
    });
    const broken = createTestDeps({ state: t.state, env: { OAUTH_KV: throwing } });
    expect(await statusOf(await guardToken(codeReq(clientId, code), broken.deps))).toEqual([400, { error: 'invalid_grant' }]);
    expect(broken.records().some((r) => r.event === 'internal_error' && r.reason === 'grant_unreadable')).toBe(true);
    // A record in a layout this code does not know (as after a library upgrade).
    for (const altered of ['not json', JSON.stringify({ id: grantId, userId: 'owner' }), JSON.stringify({ ...JSON.parse(original ?? '{}'), authCodeId: 42 }), '[]']) {
      await workerEnv.OAUTH_KV.put(key, altered);
      expect(await statusOf(await guardToken(codeReq(clientId, code), t.deps))).toEqual([400, { error: 'invalid_grant' }]);
    }
    expect(t.state.callCount('claimOnce')).toBe(0);
    await workerEnv.OAUTH_KV.put(key, original ?? '');
    expect(await exists()).toBe(true);
  });
  it('the provider’s grant record has the layout the guard relies on (fails loudly after a library upgrade)', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const a = await approveFlow(owner);
    const grantId = grantIdOf(a.code);
    expect(a.code).toMatch(ISSUED_TOKEN_RE);
    const rec = (await workerEnv.OAUTH_KV.get(`grant:owner:${grantId}`, 'json')) as Record<string, unknown>;
    expect(rec).toMatchObject({ id: grantId, userId: 'owner', clientId: owner.client.clientId, authCodeId: await sha256Hex(a.code) });
    expect(typeof rec.authCodeWrappedKey).toBe('string');
    expect(rec.metadata).toEqual({ grantedAt: expect.any(Number) });
    expect(await readGrantFacts(h.deps, grantId)).toEqual({ clientId: owner.client.clientId, authCodeId: await sha256Hex(a.code), grantedAt: (rec.metadata as { grantedAt: number }).grantedAt });
    // After the exchange the provider keeps authCodeId (a replay of the genuine code is still recognised) and drops
    // the wrapped key; access and refresh tokens have the issued shape too.
    const tokens = (await (await exchangeCode(h, owner.client, a)).json()) as Tokens;
    const used = (await workerEnv.OAUTH_KV.get(`grant:owner:${grantId}`, 'json')) as Record<string, unknown>;
    expect(used.authCodeId).toBe(await sha256Hex(a.code));
    expect(used.authCodeWrappedKey).toBeUndefined();
    expect(used.metadata).toEqual(rec.metadata);
    expect(tokens.access_token).toMatch(ISSUED_TOKEN_RE);
    expect(tokens.refresh_token).toMatch(ISSUED_TOKEN_RE);
  });
});

describe('grants older than grantsNotBefore are refused at /token (P-2)', () => {
  it('a code whose grant was stamped before the epoch is invalid_grant with nothing claimed', async () => {
    const t = depsWithClient();
    const { code, clientId, exists } = await realCode(t, { grantedAt: t.deps.now() });
    t.state.grantsNotBefore = t.deps.now() + 1;
    expect(await statusOf(await guardToken(codeReq(clientId, code), t.deps))).toEqual([400, { error: 'invalid_grant' }]);
    expect(t.state.callCount('claimOnce')).toBe(0);
    expect(await exists()).toBe(true);
    expect(t.records().some((r) => r.reason === 'grant_stale')).toBe(true);
  });
  it('a refresh token of a grant older than the epoch is invalid_grant; a newer grant refreshes normally', async () => {
    const h = harness();
    const { owner, tokens } = await issueTokens(h);
    await h.state.advanceGrantsNotBefore();
    const stale = await refreshTokens(h, owner.client, tokens.refresh_token);
    expect(stale.status).toBe(400);
    expect(await stale.json()).toEqual({ error: 'invalid_grant' });
    // A re-authorization after the epoch gets a newer stamp and works end to end.
    await ownerAction(owner.browser, 'connect-arm');
    const a = await approveFlow(owner);
    const fresh = (await (await exchangeCode(h, owner.client, a)).json()) as Tokens;
    expect((await refreshTokens(h, owner.client, fresh.refresh_token)).status).toBe(200);
  });
  it('cimd mode uses the edge guard’s control state; refresh tokens not of the issued shape are left to the provider', async () => {
    const t = createTestDeps({ env: { OAUTH_KV: workerEnv.OAUTH_KV, OAUTH_CLIENT_MODE: 'cimd' } });
    const control = await t.state.getControl();
    const calls = t.state.calls.length;
    const r = await guardToken(tokenReq({ grant_type: 'refresh_token', client_id: CIMD_CLIENT_ID, refresh_token: `owner:${'G'.repeat(16)}:${'s'.repeat(32)}` }), t.deps, { control });
    expect('forward' in r).toBe(true);   // no such grant: the provider answers invalid_grant itself
    expect(t.state.calls.length).toBe(calls);
    const odd = await guardToken(tokenReq({ grant_type: 'refresh_token', client_id: CIMD_CLIENT_ID, refresh_token: 'owner:x:y' }), t.deps);
    expect('forward' in odd).toBe(true);
  });
});

describe('through the real provider (SEC-11)', () => {
  it('of two concurrent exchanges exactly one succeeds, and the grant ends revoked', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const a = await approveFlow(owner);
    const [r1, r2] = await Promise.all([exchangeCode(h, owner.client, a), exchangeCode(h, owner.client, a)]);
    const statuses = [r1.status, r2.status].sort();
    expect(statuses).toEqual([200, 400]);
    const loser = r1.status === 400 ? r1 : r2;
    expect(await loser.json()).toMatchObject({ error: 'invalid_grant' });
    const winner = (await (r1.status === 200 ? r1 : r2).json()) as Tokens;
    // The replay revoked the grant named in the code: the winner's tokens are dead too.
    const grants = await oauthHelpers(h.deps).listUserGrants('owner');
    expect(grants.items.some((g) => g.id === grantIdOf(a.code))).toBe(false);
    expect((await callMcp(h, winner.access_token)).status).toBe(401);
    expect((await refreshTokens(h, owner.client, winner.refresh_token)).status).toBe(400);
  });
  it('a sequential replay after success is refused and revokes the grant', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const a = await approveFlow(owner);
    const ok = await exchangeCode(h, owner.client, a);
    expect(ok.status).toBe(200);
    const tokens = (await ok.json()) as Tokens;
    expect((await callMcp(h, tokens.access_token)).status).toBe(200);
    const replay = await exchangeCode(h, owner.client, a);
    expect(replay.status).toBe(400);
    expect(await replay.json()).toMatchObject({ error: 'invalid_grant' });
    expect((await callMcp(h, tokens.access_token)).status).toBe(401);
  });
  it('a provider failure (500) releases the claim, and a retry succeeds', async () => {
    // The token guard reads the grant record first (R-2); the injected KV failure hits the PROVIDER's read after it.
    let grantReadsToPass = -1;
    const kv = new Proxy(workerEnv.OAUTH_KV, {
      get(target, prop, receiver) {
        if (prop === 'get') {
          return async (key: string, opts?: unknown) => {
            if (grantReadsToPass >= 0 && key.startsWith('grant:')) {
              if (grantReadsToPass === 0) { grantReadsToPass = -1; throw new Error('KV unavailable'); }
              grantReadsToPass--;
            }
            return (target.get as (k: string, o?: unknown) => Promise<unknown>).call(target, key, opts);
          };
        }
        const v = Reflect.get(target, prop, receiver) as unknown;
        return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(target) : v;
      },
    });
    const h = harness({ kv });
    const owner = await connectedOwner(h);
    const a = await approveFlow(owner);
    grantReadsToPass = 1;
    await expect(exchangeCode(h, owner.client, a)).rejects.toThrow();
    expect(h.state.callCount('claimOnce')).toBe(1);
    expect(h.state.callCount('releaseOnce')).toBe(1);
    const retry = await exchangeCode(h, owner.client, a);
    expect(retry.status).toBe(200);
  });
  it('a KV failure in the guard’s own grant read is invalid_grant with nothing claimed, and a retry succeeds', async () => {
    let failNext = false;
    const kv = new Proxy(workerEnv.OAUTH_KV, {
      get(target, prop, receiver) {
        if (prop === 'get') {
          return async (key: string, opts?: unknown) => {
            if (failNext && key.startsWith('grant:')) { failNext = false; throw new Error('KV unavailable'); }
            return (target.get as (k: string, o?: unknown) => Promise<unknown>).call(target, key, opts);
          };
        }
        const v = Reflect.get(target, prop, receiver) as unknown;
        return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(target) : v;
      },
    });
    const h = harness({ kv });
    const owner = await connectedOwner(h);
    const a = await approveFlow(owner);
    failNext = true;
    const res = await exchangeCode(h, owner.client, a);
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'invalid_grant' });
    expect(h.state.callCount('claimOnce')).toBe(0);
    expect((await exchangeCode(h, owner.client, a)).status).toBe(200);
  });
  it('an invalid_grant answer (wrong PKCE verifier) burns the code: the retry is refused and the grant revoked', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const a = await approveFlow(owner);
    const wrong = await exchangeCode(h, owner.client, { code: a.code, verifier: 'w'.repeat(43) });
    expect(wrong.status).toBe(400);
    expect(await wrong.json()).toMatchObject({ error: 'invalid_grant' });
    const retry = await exchangeCode(h, owner.client, a);
    expect(retry.status).toBe(400);
    expect((await oauthHelpers(h.deps).listUserGrants('owner')).items.some((g) => g.id === grantIdOf(a.code))).toBe(false);
  });
  it('a wrong resource (invalid_target) releases the claim; the corrected request succeeds', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const a = await approveFlow(owner);
    expect((await exchangeCode(h, owner.client, a, { resource: 'https://evil.test/mcp' })).status).toBe(400);
    expect((await exchangeCode(h, owner.client, a)).status).toBe(200);
  });
  it('missing PKCE verifier is refused (invalid_request) without burning the code', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const a = await approveFlow(owner);
    const res = await tokenRequest(h, { grant_type: 'authorization_code', code: a.code, redirect_uri: CLAUDE_CALLBACK, resource: RESOURCE }, { basic: owner.client });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: 'invalid_request' });
    expect((await exchangeCode(h, owner.client, a)).status).toBe(200);
  });
  it('a code from a rotated client is refused by the pin (401) after rotation', async () => {
    const h = harness();
    const owner = await connectedOwner(h);
    const a = await approveFlow(owner);
    await ownerAction(owner.browser, 'client-rotate');
    const res = await exchangeCode(h, owner.client, a);
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: 'invalid_client' });
  });
});

describe('a spent address budget (Claude\'s requests share their addresses with other people\'s)', () => {
  const limiter = (allow: (key: string) => boolean): { keys: string[]; limit: (o: { key: string }) => Promise<{ success: boolean }> } => {
    const keys: string[] = [];
    return { keys, limit: async ({ key }) => { keys.push(key); return { success: allow(key) }; } };
  };
  const spent = (): Response => new Response('{"error":"rate_limited"}', { status: 429 });

  it('a request that names the owner\'s client goes on, charged to that client alone', async () => {
    const rl = limiter(() => true);
    const t = depsWithClient('client-1', { env: { RL_AUTH: rl as unknown as RateLimit } });
    const r = await guardToken(tokenReq({ grant_type: 'refresh_token', client_id: 'client-1', refresh_token: 'x' }), t.deps, { limited: spent() });
    expect('forward' in r).toBe(true);
    expect(rl.keys).toEqual([`client:${await sha256Hex('client-1')}`]);
  });

  it('every other request gets the 429, whatever is wrong with it, and the client\'s own budget can run out too', async () => {
    const rl = limiter(() => false);
    const t = depsWithClient('client-1', { env: { RL_AUTH: rl as unknown as RateLimit } });
    const others: Record<string, string>[] = [{ grant_type: 'refresh_token', client_id: 'stranger' }, { grant_type: 'refresh_token' }];
    for (const body of others) {
      expect((await statusOf(await guardToken(tokenReq(body), t.deps, { limited: spent() })))[0]).toBe(429);
    }
    expect(rl.keys).toEqual([]);
    expect((await statusOf(await guardToken(tokenReq({ grant_type: 'refresh_token', client_id: 'client-1' }), t.deps, { limited: spent() })))[0]).toBe(429);
    expect(rl.keys).toHaveLength(1);
  });
});
