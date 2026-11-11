// Adversarial review of the authentication boundary: proof-of-concept tests for CONFIRMED findings only.
//
// Every test asserts the SECURE behaviour, so every test here FAILS on the code as reviewed (2026-11-11); a fix
// is done when its test passes. Each test name starts with its finding id (R-n, see the review report).
//
// The repo's vitest.config.ts includes only test/unit and test/security, so `pnpm test <this file>` finds nothing.
// Run with the same config plus this directory, e.g. through vitest's Node API:
//   startVitest('test', ['test/review/auth-boundary.review.test.ts'],
//     { root, config: `${root}/vitest.config.ts`, include: ['test/review/**/*.test.ts'], run: true, watch: false })
//
// Harness: the real auth front (edge guard → token guard → OAuth provider → page handlers) over the real workerd
// KV binding, FakeState as the Durable Object (test/unit/auth/helpers.ts), and the real BridgeState Durable Object
// where its own behaviour is the subject (test/unit/state/helpers.ts).
import { env as workerEnv } from 'cloudflare:workers';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { NOT_ARMED_MESSAGE } from '../../src/auth/authorize';
import { ipKey } from '../../src/auth/ip';
import { LOGIN_BIND } from '../../src/auth/owner';
import { oauthHelpers } from '../../src/auth/provider';
import { parseConfig } from '../../src/core/config';
import { htmlEscape } from '../../src/core/http';
import { testEnv } from '../fakes/test-deps';
import {
  Browser, CIMD_CLIENT_ID, CLAUDE_CALLBACK, CLAUDE_COM_CALLBACK, OWNER_IP, RESOURCE, STRANGER_IP, approveFlow,
  authorizeUrl, callMcp, connectedOwner, grantIdOf, harness, issueTokens, loginOptions, ownerAction, pkce, setupOptions,
  tokenRequest, type Owner, type Tokens,
} from '../unit/auth/helpers';
import { makeReal } from '../unit/state/helpers';

afterEach(() => {
  vi.restoreAllMocks();
});

/**
 * Another address inside Anthropic's shared egress range (160.79.104.0/21, allowlisted by default): traffic of ANY
 * Anthropic customer, e.g. the Messages API MCP connector pointed at https://<host>/mcp. The harness default for
 * the owner's Claude is 160.79.104.10.
 */
const OTHER_ANTHROPIC_IP = '160.79.104.200';

/** A Cloudflare Rate Limiting binding with its real semantics: `limit` calls per key per period (one period here). */
function countingLimiter(limit: number): RateLimit & { counts: Map<string, number> } {
  const counts = new Map<string, number>();
  return {
    counts,
    limit: async ({ key }: { key: string }) => {
      const n = (counts.get(key) ?? 0) + 1;
      counts.set(key, n);
      return { success: n <= limit };
    },
  } as unknown as RateLimit & { counts: Map<string, number> };
}

/** Serves Claude's client ID metadata document (as test/unit/auth/authorize.test.ts does); no other fetch is allowed. */
function mockClaudeCimdDocument(): void {
  const doc = {
    client_id: CIMD_CLIENT_ID, client_name: 'Claude', redirect_uris: [CLAUDE_CALLBACK, CLAUDE_COM_CALLBACK],
    grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'none',
  };
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url !== CIMD_CLIENT_ID) throw new Error(`unexpected fetch ${url}`);
    return new Response(JSON.stringify(doc), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
  });
}

/**
 * The real OAUTH_KV, except that after `hold()` the next read of a `client:` record waits until `release()`.
 * This pins the moment a /token request is inside the provider (after the token guard claimed its code) so that
 * concurrent requests can be ordered deterministically. `reached` resolves once a read is being held.
 *
 * Adjusted with the R-2 fix (2026-11-11): the token guard now reads the code's `grant:` record itself, before it
 * claims anything, and refuses a fake code there, so a fake-code request never reaches the provider's `client:`
 * lookup. The gate therefore also holds the first `grant:` read, which pins request A inside /token handling just
 * the same; the three requests still overlap exactly as the reviewer arranged.
 */
function gatedKv(): { kv: KVNamespace; hold(): Promise<void>; release(): void } {
  let holding = false;
  let gate: Promise<void> = Promise.resolve();
  let open: () => void = () => undefined;
  let signalReached: () => void = () => undefined;
  const kv = new Proxy(workerEnv.OAUTH_KV, {
    get(target, prop, receiver) {
      if (prop === 'get') {
        return async (key: string, opts?: unknown) => {
          if (holding && (key.startsWith('client:') || key.startsWith('grant:'))) {
            holding = false;
            signalReached();
            await gate;
          }
          return (target.get as (k: string, o?: unknown) => Promise<unknown>).call(target, key, opts);
        };
      }
      const v = Reflect.get(target, prop, receiver) as unknown;
      return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(target) : v;
    },
  });
  return {
    kv,
    hold: () => {
      holding = true;
      gate = new Promise<void>((r) => { open = r; });
      return new Promise<void>((r) => { signalReached = r; });
    },
    release: () => open(),
  };
}

async function grantExists(h: ReturnType<typeof harness>, grantId: string): Promise<boolean> {
  return (await oauthHelpers(h.deps).listUserGrants('owner')).items.some((g) => g.id === grantId);
}

// ---------------------------------------------------------------------------------------------------------------
// R-1 (MEDIUM) edge.ts edgeGuard step 6: RL_MCP is one global bucket (key 'mcp') consumed BEFORE authentication.

describe('R-1 pre-authentication global /mcp rate limit', () => {
  it('R-1: token-less /mcp requests from another Anthropic address cannot exhaust the owner’s /mcp budget', async () => {
    const h = harness({ env: { RL_MCP: countingLimiter(120) } });
    const { tokens } = await issueTokens(h);
    // A stranger whose requests leave Anthropic's shared egress (e.g. any Claude user's connector or the Messages
    // API MCP connector pointed at https://<host>/mcp) sends one minute's worth of token-less POSTs.
    for (let i = 0; i < 120; i++) expect((await callMcp(h, null, { ip: OTHER_ANTHROPIC_IP })).status).toBe(401);
    // The owner's Claude, with a valid token, must still be served (on the reviewed code it gets 429 for 60 s).
    expect((await callMcp(h, tokens.access_token)).status).toBe(200);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// R-2 (LOW) token-guard.ts guardToken step 3: a caller WITHOUT client authentication can revoke any grant whose id it
// knows, by sending format-valid fake codes `owner:<grantId>:<anything>` (the replay logic revokes before the
// provider has authenticated the client or checked that the code is real).

describe('R-2 grant revocation by unauthenticated fake codes', () => {
  it('R-2a: own mode — three concurrent fake codes and NO client secret do not revoke the owner’s grant', async () => {
    const g = gatedKv();
    const h = harness({ kv: g.kv });
    const { owner, tokens } = await issueTokens(h);
    const grantId = grantIdOf(tokens.access_token); // known to the attacker (leaked token, code, log line, ...)
    const fake = {
      grant_type: 'authorization_code', code: `owner:${grantId}:${'x'.repeat(32)}`, client_id: owner.client.clientId,
      code_verifier: 'v'.repeat(43), redirect_uri: CLAUDE_CALLBACK,
    };
    // A: claims sha256(fake) in the token guard, then waits inside the provider's client lookup (no secret sent).
    const reached = g.hold();
    const first = tokenRequest(h, fake, { ip: OTHER_ANTHROPIC_IP });
    await reached;
    // B and C arrive while A is in flight: B sets the replay marker, C finds it set and revokes the grant.
    expect((await tokenRequest(h, fake, { ip: OTHER_ANTHROPIC_IP })).status).toBe(400);
    expect((await tokenRequest(h, fake, { ip: OTHER_ANTHROPIC_IP })).status).toBe(400);
    g.release();
    // Adjusted with the R-2 fix: the token guard refuses A (400 invalid_grant: not the grant's code, nothing claimed)
    // before the provider could refuse it for the missing client authentication (401 on the reviewed code).
    expect((await first).status).toBe(400);
    expect(await grantExists(h, grantId)).toBe(true);
    expect((await callMcp(h, tokens.access_token)).status).toBe(200);
  });

  it('R-2b: cimd mode — two sequential fake codes do not revoke the owner’s grant', async () => {
    const h = harness({ env: { OAUTH_CLIENT_MODE: 'cimd' } });
    mockClaudeCimdDocument();
    const base = await connectedOwner(h, { createClient: false });
    const owner: Owner = { ...base, client: { clientId: CIMD_CLIENT_ID, clientSecret: '' } };
    const a = await approveFlow(owner);
    const res = await tokenRequest(h, {
      grant_type: 'authorization_code', code: a.code, code_verifier: a.verifier, redirect_uri: CLAUDE_CALLBACK, resource: RESOURCE, client_id: CIMD_CLIENT_ID,
    });
    expect(res.status).toBe(200);
    const tokens = (await res.json()) as Tokens;
    const grantId = grantIdOf(tokens.access_token);
    const fake = {
      grant_type: 'authorization_code', code: `owner:${grantId}:${'x'.repeat(32)}`, client_id: CIMD_CLIENT_ID,
      code_verifier: 'v'.repeat(43), redirect_uri: CLAUDE_CALLBACK,
    };
    // The first fake code is answered invalid_grant by the provider (wrong code), which the guard "keeps" and marks
    // complete; the identical second request is then treated as a replay of a completed code and revokes the grant.
    expect((await tokenRequest(h, fake, { ip: OTHER_ANTHROPIC_IP })).status).toBe(400);
    expect((await tokenRequest(h, fake, { ip: OTHER_ANTHROPIC_IP })).status).toBe(400);
    expect(await grantExists(h, grantId)).toBe(true);
    expect((await callMcp(h, tokens.access_token)).status).toBe(200);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// R-3 (MEDIUM) bridge-state.ts putChallenge: the global cap of 5000 evicts the OLDEST live challenge, so unauthenticated
// callers spread over many ipKeys (cheap with IPv6: every /64 is its own key) evict the owner's in-flight login,
// consent, setup or add-passkey challenge; the owner's failed attempt is then counted against the owner's ipKey.

describe('R-3 global challenge eviction locks the owner out', () => {
  it('R-3a: the owner’s live challenge survives 5000 challenges minted by other ipKeys (real Durable Object)', async () => {
    const s = await makeReal();
    const ownerChallenge = 'owner-live-challenge-000000000000';
    await s.state.putChallenge('login', ownerChallenge, LOGIN_BIND, 300, await ipKey(OWNER_IP));
    await s.direct(async (api) => {
      for (let net = 0; net < 500; net++) {
        const key = await ipKey(`2001:db8:${net.toString(16)}::1`); // 500 distinct /64s
        for (let j = 0; j < 10; j++) await api.putChallenge('login', `flood-${net}-${j}-0000000000000000`, LOGIN_BIND, 300, key);
      }
    });
    expect(await s.state.takeChallenge('login', ownerChallenge, LOGIN_BIND)).toBe(true);
  });

  it('R-3b: through the front, unauthenticated /owner/login/options floods do not break the owner’s sign-in', async () => {
    const h = harness();
    const { auth } = await connectedOwner(h, { arm: false, createClient: false });
    const owner = new Browser(h, OWNER_IP);
    const opts = await loginOptions(owner);
    expect(opts.status).toBe(200);
    const { options } = (await opts.json()) as { options: Parameters<typeof auth.assert>[0] };
    // While the owner touches the passkey: 500 IPv6 /64s × 10 requests (within RL_AUTH's 30/min per ipKey).
    for (let net = 0; net < 500; net++) {
      const b = new Browser(h, `2001:db8:${net.toString(16)}::1`);
      for (let j = 0; j < 10; j++) expect((await loginOptions(b)).status).toBe(200);
    }
    const assertion = await auth.assert(options);
    expect((await owner.postJson('/owner/login/verify', { response: assertion })).status).toBe(200);
    // And the attacker's eviction must not count as the owner's failure (5 of them lock the owner's ipKey).
    expect((await h.state.lockoutStatus('passkey', await ipKey(OWNER_IP))).failures).toBe(0);
  }, 120_000);
});

// ---------------------------------------------------------------------------------------------------------------
// R-4 (LOW) config.ts parseConfig / app.ts handleFetch: the hard kill switch is on only for exactly "true", so a
// near-miss value typed during an incident leaves /mcp and /token OPEN (it fails open, unlike every other switch).

describe('R-4 hard kill switch near-miss values', () => {
  const NEAR_MISSES = ['TRUE', 'True', '1', 'yes', 'on', ' true', 'true\n', 'disabled'];

  it('R-4a: parseConfig treats any value other than absent/""/"false" as disabled', () => {
    for (const v of NEAR_MISSES) expect(parseConfig(testEnv({ BRIDGE_DISABLED: v })).disabledByEnv, JSON.stringify(v)).toBe(true);
  });

  it('R-4b: with a near-miss BRIDGE_DISABLED, /mcp and /token answer 503 through the front', async () => {
    for (const v of NEAR_MISSES) {
      const h = harness({ env: { BRIDGE_DISABLED: v } });
      expect((await callMcp(h, null)).status, `/mcp BRIDGE_DISABLED=${JSON.stringify(v)}`).toBe(503);
      expect((await tokenRequest(h, { grant_type: 'refresh_token', refresh_token: 'owner:x:y', client_id: 'c' })).status,
        `/token BRIDGE_DISABLED=${JSON.stringify(v)}`).toBe(503);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------
// R-5 (MEDIUM in cimd mode, LOW in own mode) authorize.ts showConsent step 1: an unauthenticated GET /authorize tells
// anyone whether the owner has armed the connection (403 "not armed" vs 200 consent page / 400), i.e. exactly when a
// consent-phishing link will be accepted; the not-armed text also tells whoever opened the link to arm and "retry".

describe('R-5 connect-arming oracle', () => {
  it('R-5: a stranger’s GET /authorize gets the same answer whether or not the owner has armed (cimd mode)', async () => {
    const h = harness({ env: { OAUTH_CLIENT_MODE: 'cimd' } });
    mockClaudeCimdDocument();
    const owner = await connectedOwner(h, { createClient: false, arm: false });
    const stranger = new Browser(h, STRANGER_IP);
    const probe = async (): Promise<{ status: number; saysNotArmed: boolean }> => {
      const { challenge } = await pkce(); // the attacker's own, fully valid Claude authorization request
      const res = await stranger.get(authorizeUrl({ clientId: CIMD_CLIENT_ID, challenge, state: 'attacker-state' }));
      return { status: res.status, saysNotArmed: (await res.text()).includes(htmlEscape(NOT_ARMED_MESSAGE)) };
    };
    const before = await probe();
    expect((await ownerAction(owner.browser, 'connect-arm')).status).toBe(303);
    const after = await probe();
    expect(after).toEqual(before);
  });

  it('R-5b: own mode — even a parameterless GET /authorize reveals the arming state (no knowledge needed)', async () => {
    const h = harness();
    const owner = await connectedOwner(h, { arm: false });
    const stranger = new Browser(h, STRANGER_IP);
    const before = (await stranger.get('/authorize')).status; // 403 "not armed"
    expect((await ownerAction(owner.browser, 'connect-arm')).status).toBe(303);
    const after = (await stranger.get('/authorize')).status;  // 400 "unknown client" on the reviewed code
    expect(after).toBe(before);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// R-6 (LOW) auth/ip.ts ipKey: IPv6 is keyed per /64, so one subscriber allocation (/56 = 256 keys, /48 = 65,536 keys)
// multiplies every per-IP budget: setup-token guesses (5 per 60 min), passkey failures, RL_AUTH, challenge slots.

describe('R-6 IPv6 /64 keying multiplies per-IP budgets', () => {
  it('R-6: an attacker inside one IPv6 /56 is locked out of setup-token guessing after 5 failures', async () => {
    const h = harness();
    const statuses: number[] = [];
    for (let net = 0; net < 4; net++) {
      const b = new Browser(h, `2001:db8:0:${net.toString(16)}::1`); // four /64s of the same /56
      for (let i = 0; i < 5; i++) statuses.push((await setupOptions(b, 'w'.repeat(40))).status);
    }
    expect(statuses.slice(0, 5)).toEqual([403, 403, 403, 403, 403]);
    expect(statuses.slice(5).every((s) => s === 429)).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// R-7 (LOW, informational) setup.ts handleSetup: GET /setup is 200 while enrollment is open and 404 once it is closed,
// so anyone can watch for the (recovery) window in which a SETUP_TOKEN is live.

describe('R-7 enrollment-state oracle', () => {
  it('R-7: GET /setup does not reveal whether enrollment is open', async () => {
    const h = harness();
    const stranger = new Browser(h, STRANGER_IP);
    const open = await stranger.get('/setup');
    await connectedOwner(h, { arm: false, createClient: false }); // completes enrollment
    const closed = await stranger.get('/setup');
    expect(closed.status).toBe(open.status);
  });
});
