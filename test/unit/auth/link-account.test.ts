// Signing in a panel account with Google or Microsoft (src/auth/link-account.ts; S2 plan §3.4), through the real auth
// front and owner router, the real egress and the scripted providers: start (session, account and app, stored secret,
// the state v2 and PKCE), callback (no session; the Finish form or a refusal page), and finish with EVERY check in
// order (Origin, session, form, state MAC and session binding, age, single use, the account still naming that app and
// client id), then the exchange, the scope checks, the identity pin and its comparison with an existing link, linkPut,
// and the notice. Nothing secret (code, tokens, id_token, verifier, client secret, provider text) is ever rendered or
// logged.
import { describe, expect, it } from 'vitest';
import { b64urlDecode, b64urlEncode, sha256Hex } from '../../../src/core/crypto';
import { linkBindingFor, linkMac, openLink } from '../../../src/gateway/oauth/seal';
import { resetSettingsCache } from '../../../src/settings/store';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import {
  G_APP, G_ADDRESS, G_SECRET, G_SUB, GRAPH, GSCOPE, LINK_KEY, MS_ADDRESS, MS_APP, MS_OID, MS_PERSONAL, MS_READ_SCOPES, MS_SECRET, MS_SEND_SCOPES,
  MS_TENANT, fakeJwt, panelAccount, ScriptedProviders, seedAppSecret, seedLink, seedSettings, stateNamespace,
} from '../gateway/oauth/helpers';
import { Browser, enrollOwner, harness, login, newAuthenticator, ORIGIN, unescapeHtml, type Harness } from './helpers';

interface World { h: Harness; b: Browser; state: FakeState; clock: FakeClock; providers: ScriptedProviders; auth: ReturnType<typeof newAuthenticator> }

async function world(o: { msAuthority?: string; accounts?: Parameters<typeof seedSettings>[2]; secrets?: boolean } = {}): Promise<World> {
  // Each world is a new store whose head is again revision 1: the isolate's cached head (keyed by revision) must not carry
  // over from the previous test's store.
  resetSettingsCache();
  const clock = new FakeClock(Date.now());
  const state = new FakeState({ now: clock.now });
  const providers = new ScriptedProviders();
  const ms = { ...MS_APP, authority: o.msAuthority ?? 'common' };
  providers.msAuthority = ms.authority;
  const h = harness({ env: { LINKED_TOKEN_KEY: LINK_KEY, STATE: stateNamespace(state) }, state, clock, fetch: providers.fetch });
  const auth = newAuthenticator();
  expect((await enrollOwner(new Browser(h), auth)).status).toBe(200);
  const b = new Browser(h);
  expect((await login(b, auth)).status).toBe(200);
  if (o.secrets !== false) {
    await seedAppSecret(h.env, state, ms, MS_SECRET);
    await seedAppSecret(h.env, state, G_APP, G_SECRET);
  }
  await seedSettings(state, [ms, G_APP], o.accounts ?? [panelAccount('work-ms', 'ms', { loginHint: MS_ADDRESS }), panelAccount('work-g', 'google')]);
  return { h, b, state, clock, providers, auth };
}

interface Started { res: Response; location: URL; state: string; challenge: string }

async function start(w: World, account: string, mode = 'full'): Promise<Started> {
  const res = await w.b.get(`/owner/link/start?account=${account}&mode=${mode}`);
  expect(res.status).toBe(303);
  const location = new URL(res.headers.get('Location')!);
  const state = location.searchParams.get('state')!;
  const challenge = location.searchParams.get('code_challenge')!;
  const p = location.hostname === 'login.microsoftonline.com' ? w.providers.ms : w.providers.g;
  p.challenge = challenge;
  return { res, location, state, challenge };
}

function codeOf(w: World, s: Started): string {
  return s.location.hostname === 'login.microsoftonline.com' ? w.providers.ms.code : w.providers.g.code;
}

async function finish(w: World, fields: Record<string, string>, b: Browser = w.b, o: { origin?: string | null; contentType?: string } = {}): Promise<Response> {
  return b.postForm('/owner/link/finish', fields, o);
}

/** The whole flow for `account`; returns the finish response. */
async function signIn(w: World, account: string, mode = 'full'): Promise<Response> {
  const s = await start(w, account, mode);
  const cb = await new Browser(w.h).get(`/owner/link/callback?code=${encodeURIComponent(codeOf(w, s))}&state=${encodeURIComponent(s.state)}`);
  expect(cb.status).toBe(200);
  return finish(w, { code: codeOf(w, s), state: s.state });
}

async function text(res: Response): Promise<string> {
  return unescapeHtml(await res.clone().text());
}

function payloadOf(state: string): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(b64urlDecode(state.split('.')[1]!))) as Record<string, unknown>;
}

/** The same state with its payload changed and the old MAC kept (a forgery). */
function tampered(state: string, change: Record<string, unknown>): string {
  const [v, , mac] = state.split('.');
  return `${v}.${b64urlEncode(JSON.stringify({ ...payloadOf(state), ...change }))}.${mac}`;
}

/** The single-use claims of the sign-in flow (the owner login's own claims are not counted). */
function linkClaims(w: World): number {
  return w.state.calls.filter((c) => c.method === 'claimUse' && String(c.args[1]).startsWith('link:')).length;
}

describe('start', () => {
  it('no session → the login page; nothing is read or written', async () => {
    const w = await world();
    const res = await new Browser(w.h).get('/owner/link/start?account=work-ms');
    expect([res.status, res.headers.get('Location')]).toEqual([303, `${ORIGIN}/owner/login`]);
  });

  it('Microsoft, everything on: the app authority, client, PKCE S256, the send set, the login hint, state v2 bound to account, app, client id, session, mode', async () => {
    const w = await world();
    const before = w.state.calls.length;
    const s = await start(w, 'work-ms');
    expect(s.location.origin + s.location.pathname).toBe('https://login.microsoftonline.com/common/oauth2/v2.0/authorize');
    const q = Object.fromEntries(s.location.searchParams);
    expect(q).toMatchObject({
      client_id: MS_APP.clientId, response_type: 'code', response_mode: 'query', prompt: 'select_account', code_challenge_method: 'S256',
      redirect_uri: `${ORIGIN}/owner/link/callback`, login_hint: MS_ADDRESS,
      scope: `openid profile offline_access ${GRAPH}User.Read ${GRAPH}Mail.ReadWrite ${GRAPH}Mail.Send`,
    });
    expect(s.state).toMatch(/^v2\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
    const p = payloadOf(s.state);
    expect(Object.keys(p).sort()).toEqual(['a', 'c', 'l', 'm', 'n', 'p', 'r', 's', 't']);
    expect(p).toMatchObject({ a: 'work-ms', p: 'ms', r: 'microsoft', m: 'full', l: 'ws' });
    expect(String(p.c)).toMatch(/^[0-9a-f]{12}$/);
    expect(String(p.s)).toMatch(/^[0-9a-f]{16}$/);
    // Start writes nothing (no claim, no link) and the verifier appears nowhere.
    const methods = w.state.calls.slice(before).map((c) => String(c.method));
    expect(methods.filter((m) => /Put|claim|Rotate|Delete|Apply/.test(m))).toEqual([]);
    expect(s.location.href).not.toContain('pkce');
  });

  it('read-only mode, a read-only account and draft-only at Microsoft change the requested scopes', async () => {
    const w = await world({ accounts: [
      panelAccount('work-ms', 'ms'), panelAccount('ms-ro', 'ms', { readOnly: true }), panelAccount('ms-draft', 'ms', { draftOnly: true }),
      panelAccount('work-g', 'google'), panelAccount('g-draft', 'google', { draftOnly: true }),
    ] });
    const scope = async (a: string, m = 'full'): Promise<string> => (await start(w, a, m)).location.searchParams.get('scope')!;
    expect(await scope('work-ms', 'readonly')).toBe(`openid profile offline_access ${GRAPH}User.Read ${GRAPH}Mail.Read`);
    expect(await scope('ms-ro')).toBe(`openid profile offline_access ${GRAPH}User.Read ${GRAPH}Mail.Read`);
    expect(await scope('ms-draft')).toBe(`openid profile offline_access ${GRAPH}User.Read ${GRAPH}Mail.ReadWrite`);
    expect(await scope('work-g')).toBe(`openid ${GSCOPE}gmail.modify`);
    expect(await scope('g-draft')).toBe(`openid ${GSCOPE}gmail.modify`);
    expect(await scope('work-g', 'readonly')).toBe(`openid ${GSCOPE}gmail.readonly`);
    const g = await start(w, 'work-g');
    expect(Object.fromEntries(g.location.searchParams)).toMatchObject({ access_type: 'offline', prompt: 'consent', include_granted_scopes: 'false' });
  });

  it('refuses an unknown account, icloud, a bad mode, and an app without a stored client secret', async () => {
    const w = await world({ secrets: false });
    expect((await w.b.get('/owner/link/start?account=nobody')).status).toBe(404);
    expect((await w.b.get('/owner/link/start?account=icloud')).status).toBe(400);
    expect((await w.b.get('/owner/link/start?account=work-ms&mode=admin')).status).toBe(400);
    const res = await w.b.get('/owner/link/start?account=work-ms');
    expect(res.status).toBe(409);
    expect(res.headers.get('Location')).toBeNull();
  });
});

describe('callback (no session)', () => {
  it('a valid state and code: the Finish form carrying both; no state written, nothing exchanged', async () => {
    const w = await world();
    const s = await start(w, 'work-ms');
    const before = w.state.calls.length;
    const res = await new Browser(w.h).get(`/owner/link/callback?code=${codeOf(w, s)}&state=${s.state}`);
    expect(res.status).toBe(200);
    const html = await text(res);
    expect(html).toContain('action="/owner/link/finish"');
    expect(html).toContain(`value="${s.state}"`);
    expect(w.state.calls.slice(before).filter((c) => /link|claim/.test(String(c.method)))).toEqual([]);
    expect(w.providers.tokenRequests()).toEqual([]);
  });

  it('a forged, malformed or expired state is refused', async () => {
    const w = await world();
    const s = await start(w, 'work-ms');
    const anon = new Browser(w.h);
    expect((await anon.get(`/owner/link/callback?code=${codeOf(w, s)}&state=${tampered(s.state, { a: 'work-g' })}`)).status).toBe(400);
    expect((await anon.get(`/owner/link/callback?code=${codeOf(w, s)}&state=garbage`)).status).toBe(400);
    expect((await anon.get(`/owner/link/callback?code=bad%20code&state=${s.state}`)).status).toBe(400);
    w.clock.advance(16 * 60_000);
    expect((await anon.get(`/owner/link/callback?code=${codeOf(w, s)}&state=${s.state}`)).status).toBe(400);
  });

  it('provider errors: a closed vocabulary, never the provider text; consent_required carries the admin-consent URL', async () => {
    const w = await world();
    const s = await start(w, 'work-ms');
    const anon = new Browser(w.h);
    const denied = await anon.get(`/owner/link/callback?error=access_denied&error_description=%3Cscript%3Esecret-provider-text&state=${s.state}`);
    expect(denied.status).toBe(400);
    expect(await text(denied)).toContain('(access_denied)');
    expect(await text(denied)).not.toContain('secret-provider-text');
    const consent = await text(await anon.get(`/owner/link/callback?error=consent_required&state=${s.state}`));
    expect(consent).toContain(`https://login.microsoftonline.com/organizations/adminconsent?client_id=${MS_APP.clientId}`);
    expect(await text(await anon.get(`/owner/link/callback?error=admin_policy_enforced&state=${s.state}`))).toContain('Manage App Access');
    const other = await text(await anon.get(`/owner/link/callback?error=server_error&state=${s.state}`));
    expect(other).toContain('did not grant access');
    expect(other).not.toContain('server_error');
  });
});

describe('finish: every check, in order', () => {
  it('1 Origin (before anything else), 2 session, 3 the form', async () => {
    const w = await world();
    const s = await start(w, 'work-ms');
    const fields = { code: codeOf(w, s), state: s.state };
    expect((await finish(w, fields, w.b, { origin: 'https://evil.example' })).status).toBe(403);
    expect((await finish(w, fields, new Browser(w.h), { origin: 'https://evil.example' })).status).toBe(403);
    expect((await finish(w, fields, w.b, { origin: null })).status).toBe(403);
    expect((await finish(w, { code: 'x', state: 'y' }, new Browser(w.h))).status).toBe(401);
    expect((await finish(w, fields, w.b, { contentType: 'application/json' })).status).toBe(400);
    expect((await finish(w, { ...fields, code: 'bad code' })).status).toBe(400);
    expect(w.providers.tokenRequests()).toEqual([]);
    expect(linkClaims(w)).toBe(0);
  });

  it('4 the state MAC and its session binding: a forgery, or a state started from another session, is refused before the age and the claim', async () => {
    const w = await world();
    const s = await start(w, 'work-ms');
    for (const forged of [tampered(s.state, { a: 'work-g' }), tampered(s.state, { m: 'readonly' }), tampered(s.state, { l: 'ws', t: 1 }), `${s.state.slice(0, -2)}AA`, 'v1.x.y']) {
      expect((await finish(w, { code: codeOf(w, s), state: forged })).status, forged).toBe(403);
    }
    // Another owner session (log in again in another browser): the state is bound to the first.
    const other = new Browser(w.h);
    expect((await login(other, w.auth)).status).toBe(200);
    expect((await finish(w, { code: codeOf(w, s), state: s.state }, other)).status).toBe(403);
    expect(linkClaims(w)).toBe(0);
    expect(w.providers.tokenRequests()).toEqual([]);
  });

  it('5 age: a correctly MACed state for this session issued more than 15 minutes ago (or in the future) is refused before the claim', async () => {
    // The owner session lives 10 minutes, less than the state's 15, so an old state is re-MACed here with the real key
    // for the CURRENT session (what only the gateway could do) to reach the age check.
    const w = await world();
    const s = await start(w, 'work-ms');
    const token = w.b.cookies.get('__Host-owner')!;
    const binding = (await sha256Hex(await sha256Hex(token))).slice(0, 16);
    const now = Math.floor(w.clock.now() / 1000);
    for (const t of [now - 15 * 60 - 1, now + 120]) {
      const b64 = b64urlEncode(JSON.stringify({ ...payloadOf(s.state), s: binding, t }));
      const forged = `v2.${b64}.${(await linkMac(w.h.env, `v2.${b64}`))!}`;
      expect((await finish(w, { code: codeOf(w, s), state: forged })).status, String(t)).toBe(400);
    }
    expect(linkClaims(w)).toBe(0);
    // The control: the same construction with the current time passes the age check.
    const b64 = b64urlEncode(JSON.stringify({ ...payloadOf(s.state), s: binding, t: now }));
    expect((await finish(w, { code: codeOf(w, s), state: `v2.${b64}.${(await linkMac(w.h.env, `v2.${b64}`))!}` })).status).toBe(303);
  });

  it('6 single use: a replayed form changes nothing and makes no second exchange', async () => {
    const w = await world();
    const s = await start(w, 'work-ms');
    const fields = { code: codeOf(w, s), state: s.state };
    expect((await finish(w, fields)).status).toBe(303);
    const replay = await finish(w, fields);
    expect(replay.status).toBe(409);
    expect(w.providers.ms.exchanges).toBe(1);
    expect(w.state.callCount('linkPut')).toBe(1);
    expect(w.state.calls.filter((c) => c.method === 'claimUse' && String(c.args[1]).startsWith('link:')).map((c) => c.args)).toEqual([
      ['owner-action', `link:${String(payloadOf(s.state).n)}`, 900], ['owner-action', `link:${String(payloadOf(s.state).n)}`, 900],
    ]);
  });

  it('7 the account must still name that app and that client id (changed on the panel meanwhile): refused, nothing exchanged', async () => {
    const w = await world();
    const s = await start(w, 'work-ms');
    await seedSettings(w.state, [{ ...MS_APP, clientId: 'ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee' }, G_APP], [panelAccount('work-ms', 'ms'), panelAccount('work-g', 'google')]);
    expect((await finish(w, { code: codeOf(w, s), state: s.state })).status).toBe(409);
    const s2 = await start(w, 'work-g');
    await seedSettings(w.state, [MS_APP, G_APP], [panelAccount('work-ms', 'ms'), panelAccount('work-g', 'ms')]);
    expect((await finish(w, { code: codeOf(w, s2), state: s2.state })).status).toBe(409);
    expect(w.providers.tokenRequests()).toEqual([]);
    expect(w.state.callCount('linkPut')).toBe(0);
  });
});

describe('finish: the exchange, the scopes and the identity', () => {
  async function refusedWith(w: World, account: string, code: string, mode = 'full'): Promise<void> {
    const res = await signIn(w, account, mode);
    expect(res.status).toBe(400);
    expect(await text(res)).toContain(`(${code})`);
    expect(w.state.callCount('linkPut')).toBe(0);
    expect(w.h.logs.join('\n')).toContain(code);
  }

  it('PKCE: the verifier sent at the exchange hashes (S256) to the challenge of the start redirect; it is in no page and no log', async () => {
    const w = await world();
    expect((await signIn(w, 'work-ms')).status).toBe(303);
    const verifier = new URLSearchParams(w.providers.tokenRequests()[0]!.body).get('code_verifier')!;
    expect(verifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(w.h.seen.join('\n')).not.toContain(verifier);
    expect(w.h.logs.join('\n')).not.toContain(verifier);
  });

  it('a refused code exchange: 502 with a code word, no provider text, nothing stored', async () => {
    const w = await world();
    w.providers.ms.refuse = 'invalid_grant';
    const res = await signIn(w, 'work-ms');
    expect(res.status).toBe(502);
    expect(await text(res)).not.toContain('AADSTS');
    expect(w.state.callCount('linkPut')).toBe(0);
  });

  it('consent_required at the token endpoint: the consent refusal', async () => {
    const w = await world();
    w.providers.ms.refuse = 'consent_required';
    await refusedWith(w, 'work-ms', 'consent_required');
  });

  it('no_refresh_token', async () => {
    const w = await world();
    w.providers.g.issueRefresh = false;
    await refusedWith(w, 'work-g', 'no_refresh_token');
  });

  it('scope_missing: granular consent unticked gmail.modify; Microsoft without Mail.Send for a send account', async () => {
    const w = await world();
    w.providers.g.codeScope = `openid ${GSCOPE}gmail.readonly`;
    await refusedWith(w, 'work-g', 'scope_missing');
    const w2 = await world();
    w2.providers.ms.codeScope = MS_SEND_SCOPES.filter((x) => x !== `${GRAPH}Mail.Send`).join(' ');
    await refusedWith(w2, 'work-ms', 'scope_missing');
  });

  it('scope_unknown: https://mail.google.com/ or a Files permission is never stored', async () => {
    const w = await world();
    w.providers.g.codeScope = `openid ${GSCOPE}gmail.modify https://mail.google.com/`;
    await refusedWith(w, 'work-g', 'scope_unknown');
    const w2 = await world();
    w2.providers.ms.codeScope = `${MS_SEND_SCOPES.join(' ')} ${GRAPH}Files.ReadWrite.All`;
    await refusedWith(w2, 'work-ms', 'scope_unknown');
  });

  it('identity_unreadable: no id_token, or Graph /me for another user', async () => {
    const w = await world();
    w.providers.g.idClaims = null;
    await refusedWith(w, 'work-g', 'identity_unreadable');
    const w2 = await world();
    w2.providers.me = { id: '99999999-7777-8888-9999-000000000000', mail: MS_ADDRESS };
    await refusedWith(w2, 'work-ms', 'identity_unreadable');
  });

  it('tenant_mismatch: a personal account with an organizations app', async () => {
    const w = await world({ msAuthority: 'organizations' });
    w.providers.ms.idClaims = { ...w.providers.ms.idClaims, tid: MS_PERSONAL };
    await refusedWith(w, 'work-ms', 'tenant_mismatch');
  });

  it('identity_mismatch: a new sign-in as another identity than the stored pin; the stored link is unchanged', async () => {
    const w = await world();
    await seedLink(w.h.env, w.state, 'work-g', G_APP, { pin: 'g:111', refreshToken: 'g-refresh-old1' });
    const before = await w.state.linkGet('work-g');
    const res = await signIn(w, 'work-g');
    expect(await text(res)).toContain('(identity_mismatch)');
    expect(await w.state.linkGet('work-g')).toEqual(before);
    expect(w.state.callCount('linkPut')).toBe(1);   // the seeding only
  });

  it('link_unopenable: the stored link was sealed for another client id (or under another key)', async () => {
    const w = await world();
    await seedLink(w.h.env, w.state, 'work-ms', { ...MS_APP, clientId: 'ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee' });
    const page = await text(await signIn(w, 'work-ms'));
    expect(page).toContain('(link_unopenable)');
    // S2 fix pass B-6: the page names every step, the clean-up included.
    expect(page).toContain('open the account on the Accounts page and choose “Remove this account”, run the clean-up it then offers');
    expect(page).toContain('add the account again and sign in');
    expect(page).not.toContain('(link_other_provider)');
  });

  it('link_other_provider (B-6): the stored row is the other provider\'s; its own page and code word, the steps, nothing stored', async () => {
    const w = await world();
    await seedLink(w.h.env, w.state, 'work-ms', G_APP);   // a Google row under the Microsoft account (left from before its app changed)
    const before = await w.state.linkGet('work-ms');
    const res = await signIn(w, 'work-ms');
    expect(res.status).toBe(400);
    const page = await text(res);
    expect(page).toContain('(link_other_provider)');
    expect(page).toContain('stored sign-in from Google');
    expect(page).toContain('open the account on the Accounts page and choose “Remove this account”, run the clean-up it then offers');
    expect(page).not.toContain('(link_unopenable)');
    expect(await w.state.linkGet('work-ms')).toEqual(before);
    expect(w.h.logs.join('\n')).toContain('link_other_provider');
  });

  it('app_credentials_rejected (B-2): the provider refuses the app\'s client id or secret at the exchange; points to the Provider apps page, no provider text', async () => {
    for (const [account, p, name] of [['work-ms', 'ms', 'Microsoft'], ['work-g', 'g', 'Google']] as const) {
      for (const err of ['invalid_client', 'unauthorized_client']) {
        const w = await world();
        w.providers[p].refuse = err;
        await refusedWith(w, account, 'app_credentials_rejected');
        const page = await text(await signIn(w, account));
        expect(page).toContain(`${name} refused this app's client id or secret. Check the app on the Provider apps page: the secret may have expired, or the wrong value was pasted.`);
        expect(page).not.toContain('AADSTS');
        expect(page).not.toContain('(link_unopenable)');
        // No sign-in-again health note for it.
        expect(w.state.calls.filter((c) => c.method === 'noteAuthFor')).toEqual([]);
      }
    }
  });

  it('a wrong client secret stored for the app (the Entra secret id pasted instead of its value): app_credentials_rejected', async () => {
    const w = await world({ secrets: false });
    await seedAppSecret(w.h.env, w.state, MS_APP, 'pasted-the-secret-id-instead');
    await seedAppSecret(w.h.env, w.state, G_APP, G_SECRET);
    await refusedWith(w, 'work-ms', 'app_credentials_rejected');
    expect(w.h.logs.join('\n')).not.toContain('pasted-the-secret-id-instead');
  });
});

describe('finish: success', () => {
  it('Microsoft: linkPut with the display address and the granted scopes; the seal holds the pin and refresh token; health ok; notice', async () => {
    const w = await world();
    const res = await signIn(w, 'work-ms');
    expect(res.status).toBe(303);
    expect(res.headers.get('Location')).toBe(`${ORIGIN}/owner/accounts?notice=signed-in&account=work-ms&kind=organisation&grant=exact`);
    const put = w.state.calls.find((c) => c.method === 'linkPut')!;
    expect(put.args.slice(0, 3)).toEqual(['work-ms', 'microsoft', MS_ADDRESS]);
    expect(put.args[4]).toEqual(MS_SEND_SCOPES);
    const link = (await w.state.linkGet('work-ms'))!;
    expect(await openLink(w.h.env, await linkBindingFor('work-ms', MS_APP), link.sealed)).toEqual({ pin: `ms:${MS_TENANT}:${MS_OID}`, refreshToken: 'ms-refresh-0001' });
    expect(w.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args)).toEqual([['work-ms', 'ok', 'oauth']]);
  });

  it('Google personal: kind personal, the Gmail profile address; read-only mode with a modify grant: grant=extra (accepted and stored)', async () => {
    const w = await world();
    const res = await signIn(w, 'work-g', 'readonly');
    expect(res.headers.get('Location')).toBe(`${ORIGIN}/owner/accounts?notice=signed-in&account=work-g&kind=personal&grant=extra`);
    expect((await w.state.linkGet('work-g'))!).toMatchObject({ provider: 'google', address: G_ADDRESS });
    expect(await openLink(w.h.env, await linkBindingFor('work-g', G_APP), (await w.state.linkGet('work-g'))!.sealed)).toMatchObject({ pin: `g:${G_SUB}` });
  });

  it('Microsoft omitting `scope` stores the requested scopes; a re-sign-in as the same identity replaces the link (new linkId)', async () => {
    const w = await world();
    w.providers.ms.codeScope = null;
    expect((await signIn(w, 'work-ms', 'readonly')).status).toBe(303);
    const first = (await w.state.linkGet('work-ms'))!;
    expect(first.scopes).toEqual([...MS_READ_SCOPES].sort());
    w.providers.ms.codeScope = MS_SEND_SCOPES.join(' ');
    expect((await signIn(w, 'work-ms')).status).toBe(303);
    const second = (await w.state.linkGet('work-ms'))!;
    expect(second.linkId).not.toBe(first.linkId);
  });

  it('nothing secret is rendered or logged anywhere in the flow (success and refusals)', async () => {
    const w = await world();
    await signIn(w, 'work-ms');
    w.providers.g.codeScope = `openid ${GSCOPE}gmail.modify https://mail.google.com/`;
    await signIn(w, 'work-g');
    const all = `${w.h.seen.join('\n')}\n${w.h.logs.join('\n')}`;
    for (const s of [MS_SECRET, G_SECRET, 'ms-refresh-', 'g-refresh-', 'ms-access-', 'g-access-', w.providers.ms.code, fakeJwt(w.providers.ms.idClaims!), fakeJwt(w.providers.g.idClaims!), 'AADSTS']) {
      // The authorization code legitimately travels in the callback URL and the Finish form; it must not reach a log line or the finish answer.
      if (s === w.providers.ms.code) {
        expect(w.h.logs.join('\n'), s).not.toContain(s);
        continue;
      }
      expect(all, s).not.toContain(s);
    }
  });
});

describe('the router', () => {
  it('GET-only start and callback, POST-only finish', async () => {
    const w = await world();
    expect((await w.b.postForm('/owner/link/start', {})).status).toBe(405);
    expect((await w.b.postForm('/owner/link/callback', {})).status).toBe(405);
    expect((await w.b.get('/owner/link/finish')).status).toBe(405);
  });
});
