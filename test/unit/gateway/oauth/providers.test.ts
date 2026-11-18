// Per-app OAuth (src/gateway/oauth/providers.ts; plan §3.6): the scope sets per provider and switch combination, the
// call-time requirements, the granted-scope check against the known universe (missing, unknown, known extras), the
// refresh-time narrowing, the authorize URLs, the code and refresh grants through the REAL egress, and Google's revoke.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../../src/core/errors';
import { VAULT_HINTS } from '../../../../src/gateway/call-context';
import {
  adminConsentUrl, appCredentialsHint, authorizeUrl, checkGranted, exchangeCode, grantExceeds, narrowedScopes, normalizeScope, parseScopes, refreshAccess,
  refreshScope, relinkHint, requestedScopes, requiredScopes, revokeGoogle, scopeAbilities, scopesKnown,
} from '../../../../src/gateway/oauth/providers';
import {
  G_APP, G_CLIENT, G_READ_SCOPES, G_SECRET, G_WRITE_SCOPES, GRAPH, GSCOPE, linkedDeps, MS_APP, MS_CLIENT, MS_READ_SCOPES, MS_SECRET, MS_SEND_SCOPES,
  MS_WRITE_SCOPES, seedAppSecret,
} from './helpers';

const R = { read: true, write: false, send: false };
const W = { read: true, write: true, send: false };
const S = { read: true, write: false, send: true };
const WS = { read: true, write: true, send: true };

async function failure(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BridgeError) return e;
    throw e;
  }
  throw new Error('expected a BridgeError');
}

describe('requestedScopes (plan §3.6 table)', () => {
  it('Microsoft: read set, write set (write, or send with draft-only), send set; openid profile offline_access User.Read always', () => {
    const base = ['openid', 'profile', 'offline_access', `${GRAPH}User.Read`];
    expect(requestedScopes('microsoft', R, false)).toEqual([...base, `${GRAPH}Mail.Read`]);
    expect(requestedScopes('microsoft', R, true)).toEqual([...base, `${GRAPH}Mail.Read`]);
    expect(requestedScopes('microsoft', W, false)).toEqual([...base, `${GRAPH}Mail.ReadWrite`]);
    expect(requestedScopes('microsoft', W, true)).toEqual([...base, `${GRAPH}Mail.ReadWrite`]);
    // Draft-only at sign-in leaves Mail.Send out: structural draft-only.
    expect(requestedScopes('microsoft', S, true)).toEqual([...base, `${GRAPH}Mail.ReadWrite`]);
    expect(requestedScopes('microsoft', WS, true)).toEqual([...base, `${GRAPH}Mail.ReadWrite`]);
    expect(requestedScopes('microsoft', S, false)).toEqual([...base, `${GRAPH}Mail.ReadWrite`, `${GRAPH}Mail.Send`]);
    expect(requestedScopes('microsoft', WS, false)).toEqual([...base, `${GRAPH}Mail.ReadWrite`, `${GRAPH}Mail.Send`]);
  });

  it('Google: openid + gmail.readonly for read only, openid + gmail.modify for write or send (any draft-only)', () => {
    expect(requestedScopes('google', R, false)).toEqual(['openid', `${GSCOPE}gmail.readonly`]);
    for (const ops of [W, S, WS]) for (const d of [false, true]) expect(requestedScopes('google', ops, d)).toEqual(['openid', `${GSCOPE}gmail.modify`]);
  });

  it('never requests https://mail.google.com/, gmail.send, Files.* or anything outside the universe', () => {
    for (const p of ['google', 'microsoft'] as const) {
      for (const ops of [R, W, S, WS]) for (const d of [false, true]) expect(scopesKnown(p, requestedScopes(p, ops, d))).toBe(true);
    }
  });
});

describe('requiredScopes and scopeAbilities (call-time floor)', () => {
  it('read is Mail.Read or Mail.ReadWrite; write Mail.ReadWrite; submission Mail.Send', () => {
    expect(requiredScopes('microsoft', 'read')).toEqual([`${GRAPH}Mail.Read`, `${GRAPH}Mail.ReadWrite`]);
    expect(requiredScopes('microsoft', 'write')).toEqual([`${GRAPH}Mail.ReadWrite`]);
    expect(requiredScopes('microsoft', 'send')).toEqual([`${GRAPH}Mail.Send`]);
    expect(requiredScopes('google', 'read')).toEqual([`${GSCOPE}gmail.readonly`, `${GSCOPE}gmail.modify`]);
    expect(requiredScopes('google', 'write')).toEqual([`${GSCOPE}gmail.modify`]);
    expect(requiredScopes('google', 'send')).toEqual([`${GSCOPE}gmail.modify`]);
  });

  it('scopeAbilities reads normalized forms and ignores unknown entries', () => {
    expect(scopeAbilities('microsoft', MS_READ_SCOPES)).toEqual({ read: true, write: false, send: false });
    expect(scopeAbilities('microsoft', MS_WRITE_SCOPES)).toEqual({ read: true, write: true, send: false });
    expect(scopeAbilities('microsoft', MS_SEND_SCOPES)).toEqual({ read: true, write: true, send: true });
    expect(scopeAbilities('microsoft', ['MAIL.READ', '00000003-0000-0000-c000-000000000000/Mail.Send'])).toEqual({ read: true, write: false, send: true });
    expect(scopeAbilities('microsoft', ['User.Read', 'Files.ReadWrite.All'])).toEqual({ read: false, write: false, send: false });
    expect(scopeAbilities('google', G_READ_SCOPES)).toEqual({ read: true, write: false, send: false });
    expect(scopeAbilities('google', G_WRITE_SCOPES)).toEqual({ read: true, write: true, send: true });
    // Google scopes are exact strings: a bare 'gmail.modify' is not Google's form.
    expect(scopeAbilities('google', ['gmail.modify'])).toEqual({ read: false, write: false, send: false });
  });

  it('normalizeScope: the universe only', () => {
    expect(normalizeScope('microsoft', `${GRAPH}Mail.ReadWrite`)).toBe('mail.readwrite');
    expect(normalizeScope('microsoft', 'offline_access')).toBe('offline_access');
    expect(normalizeScope('microsoft', `${GRAPH}Files.Read`)).toBeNull();
    expect(normalizeScope('microsoft', `${GRAPH}Mail.Send.Shared`)).toBeNull();
    expect(normalizeScope('google', `${GSCOPE}userinfo.email`)).toBe('email');
    expect(normalizeScope('google', 'https://mail.google.com/')).toBeNull();
    expect(normalizeScope('google', `${GSCOPE}gmail.send`)).toBeNull();
    expect(normalizeScope('google', `${GRAPH}Mail.Read`)).toBeNull();
  });
});

describe('checkGranted', () => {
  it('ok when the grant covers the request; Mail.ReadWrite and gmail.modify cover the read request', () => {
    expect(checkGranted('microsoft', MS_READ_SCOPES, requestedScopes('microsoft', R, false))).toBe('ok');
    expect(checkGranted('microsoft', ['Mail.Read', 'User.Read', 'profile', 'openid', 'email', 'offline_access'], requestedScopes('microsoft', R, false))).toBe('ok');
    expect(checkGranted('microsoft', MS_WRITE_SCOPES, requestedScopes('microsoft', R, false))).toBe('ok');
    expect(checkGranted('microsoft', MS_SEND_SCOPES, requestedScopes('microsoft', WS, false))).toBe('ok');
    expect(checkGranted('google', G_WRITE_SCOPES, requestedScopes('google', R, false))).toBe('ok');
  });

  it('missing: granular consent unticked a needed scope, or nothing was granted', () => {
    expect(checkGranted('microsoft', MS_READ_SCOPES, requestedScopes('microsoft', W, false))).toBe('missing');
    expect(checkGranted('microsoft', MS_WRITE_SCOPES, requestedScopes('microsoft', WS, false))).toBe('missing');
    expect(checkGranted('microsoft', ['User.Read', 'openid'], requestedScopes('microsoft', R, false))).toBe('missing');
    expect(checkGranted('google', ['openid'], requestedScopes('google', R, false))).toBe('missing');
    expect(checkGranted('google', G_READ_SCOPES, requestedScopes('google', W, false))).toBe('missing');
    expect(checkGranted('google', [], requestedScopes('google', R, false))).toBe('missing');
  });

  it('unknown: any granted scope outside the universe refuses, checked before missing', () => {
    for (const extra of [`${GRAPH}Files.ReadWrite.All`, 'Calendars.ReadWrite', 'Mail.Send.Shared', `${GRAPH}.default`]) {
      expect(checkGranted('microsoft', [...MS_SEND_SCOPES, extra], requestedScopes('microsoft', R, false)), extra).toBe('unknown');
      expect(checkGranted('microsoft', ['openid', extra], requestedScopes('microsoft', WS, false)), extra).toBe('unknown');
    }
    for (const extra of ['https://mail.google.com/', `${GSCOPE}gmail.send`, `${GSCOPE}gmail.compose`, `${GSCOPE}drive`]) {
      expect(checkGranted('google', [...G_WRITE_SCOPES, extra], requestedScopes('google', W, false)), extra).toBe('unknown');
    }
  });

  it('known extras are accepted and reported by grantExceeds (Microsoft re-reporting an earlier Mail.Send)', () => {
    const readReq = requestedScopes('microsoft', R, false);
    expect(checkGranted('microsoft', MS_SEND_SCOPES, readReq)).toBe('ok');
    expect(grantExceeds('microsoft', MS_SEND_SCOPES, readReq)).toBe(true);
    expect(grantExceeds('microsoft', MS_READ_SCOPES, readReq)).toBe(false);
    expect(grantExceeds('google', G_WRITE_SCOPES, requestedScopes('google', R, false))).toBe(true);
    expect(grantExceeds('google', G_WRITE_SCOPES, requestedScopes('google', W, false))).toBe(false);
  });
});

describe('parseScopes, narrowedScopes and refreshScope', () => {
  it('parseScopes splits, de-duplicates and bounds', () => {
    expect(parseScopes(' openid  openid\tprofile ')).toEqual(['openid', 'profile']);
    expect(parseScopes('')).toBeNull();
    expect(parseScopes(undefined)).toBeNull();
    expect(parseScopes(Array.from({ length: 33 }, (_, i) => `s${i}`).join(' '))).toBeNull();
    expect(parseScopes(`${'x'.repeat(257)}`)).toBeNull();
  });

  it('narrowedScopes drops mail scopes the refresh no longer reports and keeps the others', () => {
    expect(narrowedScopes('google', G_WRITE_SCOPES, [`${GSCOPE}gmail.readonly`])).toEqual(['openid']);
    expect(narrowedScopes('google', ['openid', `${GSCOPE}gmail.readonly`, `${GSCOPE}gmail.modify`], ['openid', `${GSCOPE}gmail.readonly`]))
      .toEqual(['openid', `${GSCOPE}gmail.readonly`]);
    // Microsoft omitting openid/offline_access is not a narrowing.
    expect(narrowedScopes('microsoft', MS_SEND_SCOPES, [`${GRAPH}Mail.ReadWrite`, `${GRAPH}Mail.Send`, `${GRAPH}User.Read`])).toBeNull();
    expect(narrowedScopes('microsoft', MS_SEND_SCOPES, [`${GRAPH}Mail.ReadWrite`, `${GRAPH}User.Read`]))
      .toEqual(MS_SEND_SCOPES.filter((s) => s !== `${GRAPH}Mail.Send`));
    expect(narrowedScopes('microsoft', [`${GRAPH}Mail.Read`], [])).toBeNull();   // nothing would remain
  });

  it('refreshScope: the pre-S2 string for the read set; the held mail scopes otherwise', () => {
    expect(refreshScope([`${GRAPH}Mail.Read`, `${GRAPH}User.Read`])).toBe('offline_access https://graph.microsoft.com/Mail.Read https://graph.microsoft.com/User.Read');
    expect(refreshScope(MS_SEND_SCOPES)).toBe('offline_access https://graph.microsoft.com/Mail.ReadWrite https://graph.microsoft.com/Mail.Send https://graph.microsoft.com/User.Read');
  });
});

describe('authorizeUrl', () => {
  it('Microsoft: the app authority, client, PKCE S256, response_mode=query, prompt=select_account, the login hint and the callback', () => {
    const u = new URL(authorizeUrl('https://bridge.test', MS_APP, { state: 'st', codeChallenge: 'ch', scopes: requestedScopes('microsoft', WS, false), loginHint: 'owner@work.example' }));
    expect(u.origin + u.pathname).toBe('https://login.microsoftonline.com/common/oauth2/v2.0/authorize');
    expect(Object.fromEntries(u.searchParams)).toEqual({
      client_id: MS_CLIENT, response_type: 'code', redirect_uri: 'https://bridge.test/owner/link/callback', state: 'st', code_challenge: 'ch',
      code_challenge_method: 'S256', response_mode: 'query', prompt: 'select_account', login_hint: 'owner@work.example',
      scope: requestedScopes('microsoft', WS, false).join(' '),
    });
  });

  it('Google: access_type=offline, prompt=consent, include_granted_scopes=false; no login_hint when none', () => {
    const u = new URL(authorizeUrl('https://bridge.test', G_APP, { state: 'st', codeChallenge: 'ch', scopes: requestedScopes('google', R, false) }));
    expect(u.origin + u.pathname).toBe('https://accounts.google.com/o/oauth2/v2/auth');
    expect(Object.fromEntries(u.searchParams)).toEqual({
      client_id: G_CLIENT, response_type: 'code', redirect_uri: 'https://bridge.test/owner/link/callback', state: 'st', code_challenge: 'ch',
      code_challenge_method: 'S256', access_type: 'offline', prompt: 'consent', include_granted_scopes: 'false',
      scope: `openid ${GSCOPE}gmail.readonly`,
    });
  });

  it('adminConsentUrl: the tenant of a GUID authority, else organizations', () => {
    expect(adminConsentUrl(MS_APP)).toBe(`https://login.microsoftonline.com/organizations/adminconsent?client_id=${MS_CLIENT}`);
    expect(adminConsentUrl({ ...MS_APP, authority: '11111111-2222-3333-4444-555555555555' })).toContain('/11111111-2222-3333-4444-555555555555/adminconsent?');
  });
});

describe('the grants, through the real egress', () => {
  it('exchangeCode (Microsoft): the app token path, the grant form with scope, the app client credentials; id_token kept', async () => {
    const t = linkedDeps();
    await seedAppSecret(t.env, t.state, MS_APP);
    const scopes = requestedScopes('microsoft', WS, false);
    const g = await exchangeCode(t.deps, MS_APP, t.providers.ms.code, 'v'.repeat(43), scopes);
    expect(g.refreshToken).toBe('ms-refresh-0001');
    expect(g.idToken).toMatch(/^[\w-]+\.[\w-]+\.[\w-]*$/);
    const [req] = t.providers.tokenRequests();
    expect(req!.url.href).toBe('https://login.microsoftonline.com/common/oauth2/v2.0/token');
    expect(Object.fromEntries(new URLSearchParams(req!.body))).toEqual({
      grant_type: 'authorization_code', code: t.providers.ms.code, redirect_uri: 'https://bridge.test/owner/link/callback', code_verifier: 'v'.repeat(43),
      scope: scopes.join(' '), client_id: MS_CLIENT, client_secret: MS_SECRET,
    });
    expect(t.state.callCount('secretGet')).toBe(1);
  });

  it('exchangeCode (Google): no scope in the form; refreshAccess (Google): no rotation', async () => {
    const t = linkedDeps();
    await seedAppSecret(t.env, t.state, G_APP);
    await exchangeCode(t.deps, G_APP, t.providers.g.code, 'v'.repeat(43), requestedScopes('google', W, false));
    expect(new URLSearchParams(t.providers.tokenRequests()[0]!.body).has('scope')).toBe(false);
    const r = await refreshAccess(t.deps, G_APP, 'g-refresh-0001', G_WRITE_SCOPES, 5000);
    expect(r.refreshToken).toBeNull();
    expect(Object.fromEntries(new URLSearchParams(t.providers.tokenRequests()[1]!.body))).toEqual({
      grant_type: 'refresh_token', refresh_token: 'g-refresh-0001', client_id: G_CLIENT, client_secret: G_SECRET,
    });
  });

  it('a refused grant maps to relink_required / consent_required / token_refused without provider text', async () => {
    const t = linkedDeps();
    await seedAppSecret(t.env, t.state, MS_APP);
    for (const [err, reason] of [['invalid_grant', 'relink_required'], ['interaction_required', 'consent_required'], ['invalid_scope', 'token_refused']] as const) {
      t.providers.ms.refuse = err;
      const e = await failure(refreshAccess(t.deps, MS_APP, 'ms-refresh-0001', MS_READ_SCOPES, 5000));
      expect([e.code, e.detail.reason]).toEqual(['upstream_auth_failed', reason]);
      expect(JSON.stringify(e.detail)).not.toContain('AADSTS');
    }
  });

  it('the provider refusing the APP (invalid_client, unauthorized_client) is app_credentials_rejected, never relink_required, at refresh and at the code exchange (B-2)', async () => {
    for (const [app, p, kind] of [[MS_APP, 'ms', 'm365'], [G_APP, 'g', 'gmail']] as const) {
      for (const err of ['invalid_client', 'unauthorized_client']) {
        const t = linkedDeps();
        await seedAppSecret(t.env, t.state, app);
        t.providers[p].refuse = err;
        const scopes = app.provider === 'microsoft' ? MS_READ_SCOPES : G_READ_SCOPES;
        for (const e of [
          await failure(refreshAccess(t.deps, app, p === 'ms' ? 'ms-refresh-0001' : 'g-refresh-0001', scopes, 5000)),
          await failure(exchangeCode(t.deps, app, t.providers[p].code, 'v'.repeat(43), scopes)),
        ]) {
          expect([e.code, e.detail.reason], `${p} ${err}`).toEqual(['upstream_auth_failed', 'app_credentials_rejected']);
          expect(e.detail.hint).toBe(appCredentialsHint(kind));
          expect(e.detail.hint).toContain('Provider apps');
          expect(JSON.stringify(e.detail)).not.toContain('AADSTS');
        }
      }
    }
    // A wrong client secret (the scripted provider answers 401 invalid_client itself): the same.
    const t = linkedDeps();
    await seedAppSecret(t.env, t.state, MS_APP, 'the-secret-id-not-its-value');
    const e = await failure(refreshAccess(t.deps, MS_APP, 'ms-refresh-0001', MS_READ_SCOPES, 5000));
    expect([e.code, e.detail.reason]).toEqual(['upstream_auth_failed', 'app_credentials_rejected']);
    expect(JSON.stringify(e.detail)).not.toContain('the-secret-id-not-its-value');
  });

  it('appCredentialsHint is one of the vault hints a mail call keeps (call-context VAULT_HINTS), per provider', () => {
    for (const p of ['m365', 'gmail'] as const) {
      expect(VAULT_HINTS).toContain(appCredentialsHint(p));
      expect(appCredentialsHint(p)).not.toBe(relinkHint(p));
    }
  });

  it('no stored client secret: disabled, and nothing is sent', async () => {
    const t = linkedDeps();
    const e = await failure(refreshAccess(t.deps, MS_APP, 'ms-refresh-0001', MS_READ_SCOPES, 5000));
    expect(e.code).toBe('disabled');
    expect(t.providers.requests).toEqual([]);
  });
});

describe('revokeGoogle', () => {
  it('POSTs the token only (no client credentials) to /revoke; true on 200', async () => {
    const t = linkedDeps();
    expect(await revokeGoogle(t.deps, G_APP, 'g-refresh-0001')).toBe(true);
    const [r] = t.providers.requests;
    expect(r!.url.href).toBe('https://oauth2.googleapis.com/revoke');
    expect(r!.method).toBe('POST');
    expect(Object.fromEntries(new URLSearchParams(r!.body))).toEqual({ token: 'g-refresh-0001' });
    expect(t.state.callCount('secretGet')).toBe(0);
  });

  it('false on another answer, for a Microsoft app or a malformed token; never throws', async () => {
    const t = linkedDeps();
    expect(await revokeGoogle(t.deps, G_APP, 'some-other-token')).toBe(false);
    expect(await revokeGoogle(t.deps, MS_APP, 'g-refresh-0001')).toBe(false);
    expect(await revokeGoogle(t.deps, G_APP, 'has space in it')).toBe(false);
    expect(t.providers.requests).toHaveLength(1);
  });
});
