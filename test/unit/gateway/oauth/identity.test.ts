// The identity pin (src/gateway/oauth/identity.ts; plan §3.5): claims from the code-exchange id_token, cross-checked with
// Graph /me or the Gmail profile; the pin is a stable id (Microsoft tid+oid, Google sub), never the address; the account
// kind; the authority rules (consumers ⇒ personal, organizations ⇒ organisation, GUID ⇒ that tenant).
import { describe, expect, it } from 'vitest';
import { GMAIL_PROFILE_PATH, GRAPH_ME_PATH, identityOf, idTokenClaims, pinOf } from '../../../../src/gateway/oauth/identity';
import type { OAuthApp } from '../../../../src/gateway/oauth/providers';
import { fakeJwt, G_ADDRESS, G_APP, G_CLIENT, G_SUB, linkedDeps, MS_ADDRESS, MS_APP, MS_CLIENT, MS_OID, MS_PERSONAL, MS_TENANT } from './helpers';

const MS_CLAIMS = { aud: MS_CLIENT, tid: MS_TENANT, oid: MS_OID, preferred_username: MS_ADDRESS };
const G_CLAIMS = { aud: G_CLIENT, iss: 'https://accounts.google.com', sub: G_SUB, email: G_ADDRESS };

/** Runs identityOf with a scripted grant: an access token the scripted providers accept, and `claims` as the id_token. */
async function identify(app: OAuthApp, claims: Record<string, unknown> | null, o: { me?: Record<string, unknown>; profile?: Record<string, unknown> } = {}) {
  const t = linkedDeps();
  if (o.me !== undefined) t.providers.me = o.me;
  if (o.profile !== undefined) t.providers.profile = o.profile;
  const p = app.provider === 'microsoft' ? 'ms' : 'g';
  t.providers[p].issued.add(`${p}-access-000001`);
  const r = await identityOf(t.deps, app, { accessToken: `${p}-access-000001`, idToken: claims === null ? null : fakeJwt(claims) });
  return { r, t };
}

describe('idTokenClaims and pinOf', () => {
  it('reads the payload without a signature check; anything that is not a three-part JWT with an object payload is null', () => {
    expect(idTokenClaims(fakeJwt({ a: 1 }))).toEqual({ a: 1 });
    for (const bad of [null, '', 'a.b', 'a.b.c.d', `x.${btoa('[1]')}.y`, 'x.!!!.y', 42]) expect(idTokenClaims(bad), String(bad)).toBeNull();
  });

  it('Microsoft ms:<tid>:<oid> (lowercased GUIDs); Google g:<sub> (digits)', () => {
    expect(pinOf('microsoft', { tid: MS_TENANT.toUpperCase(), oid: MS_OID })).toBe(`ms:${MS_TENANT}:${MS_OID}`);
    expect(pinOf('microsoft', { tid: MS_TENANT })).toBeNull();
    expect(pinOf('microsoft', { tid: 'not-a-guid', oid: MS_OID })).toBeNull();
    expect(pinOf('google', { sub: G_SUB })).toBe(`g:${G_SUB}`);
    expect(pinOf('google', { sub: 'abc' })).toBeNull();
    expect(pinOf('google', { sub: '1'.repeat(256) })).toBeNull();
    expect(pinOf('google', { email: G_ADDRESS })).toBeNull();
  });
});

describe('Microsoft', () => {
  it('pins tid+oid, checks Graph /me id = oid, shows mail; organisation kind', async () => {
    const { r, t } = await identify(MS_APP, MS_CLAIMS);
    expect(r).toEqual({ pin: `ms:${MS_TENANT}:${MS_OID}`, address: MS_ADDRESS, kind: 'organisation' });
    expect(t.providers.apiRequests('graph.microsoft.com').map((x) => x.url.pathname + x.url.search)).toEqual([GRAPH_ME_PATH]);
  });

  it('personal tenant → personal; the display falls back to userPrincipalName then preferred_username', async () => {
    const claims = { ...MS_CLAIMS, tid: MS_PERSONAL };
    expect((await identify(MS_APP, claims, { me: { id: MS_OID, userPrincipalName: 'upn@outlook.example' } })).r)
      .toEqual({ pin: `ms:${MS_PERSONAL}:${MS_OID}`, address: 'upn@outlook.example', kind: 'personal' });
    expect((await identify(MS_APP, claims, { me: { id: MS_OID } })).r).toMatchObject({ address: MS_ADDRESS });
  });

  it('a personal account whose Graph id is the 16-hex form of the oid is accepted (personal tenant only)', async () => {
    const oid = '00000000-0000-0000-6a7b-8c9d0e1f2a3b';
    expect((await identify(MS_APP, { ...MS_CLAIMS, tid: MS_PERSONAL, oid }, { me: { id: '6a7b8c9d0e1f2a3b', mail: MS_ADDRESS } })).r).toMatchObject({ kind: 'personal' });
    expect((await identify(MS_APP, { ...MS_CLAIMS, oid }, { me: { id: '6a7b8c9d0e1f2a3b', mail: MS_ADDRESS } })).r).toEqual({ refused: 'identity_unreadable' });
  });

  it('identity_unreadable: no id_token, another audience, a missing oid, a /me for another user, no usable address', async () => {
    for (const [claims, me] of [
      [null, undefined], [{ ...MS_CLAIMS, aud: 'ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee' }, undefined], [{ ...MS_CLAIMS, oid: undefined }, undefined],
      [MS_CLAIMS, { id: '99999999-7777-8888-9999-000000000000', mail: MS_ADDRESS }], [{ aud: MS_CLIENT, tid: MS_TENANT, oid: MS_OID }, { id: MS_OID }],
    ] as const) {
      expect((await identify(MS_APP, claims as Record<string, unknown> | null, me === undefined ? {} : { me: { ...me } })).r, JSON.stringify(claims)).toEqual({ refused: 'identity_unreadable' });
    }
  });

  it('the address is never the identity: another address with the same tid+oid gives the same pin', async () => {
    const a = (await identify(MS_APP, MS_CLAIMS, { me: { id: MS_OID, mail: 'renamed@work.example' } })).r;
    expect(a).toMatchObject({ pin: `ms:${MS_TENANT}:${MS_OID}`, address: 'renamed@work.example' });
  });

  it('authority rules: consumers ⇒ personal, organizations ⇒ organisation, a GUID ⇒ that tenant (tenant_mismatch, before /me)', async () => {
    const consumers = { ...MS_APP, authority: 'consumers' };
    const orgs = { ...MS_APP, authority: 'organizations' };
    const guid = { ...MS_APP, authority: '22222222-2222-3333-4444-555555555555' };
    const c = await identify(consumers, MS_CLAIMS);
    expect(c.r).toEqual({ refused: 'tenant_mismatch' });
    expect(c.t.providers.requests).toEqual([]);
    expect((await identify(consumers, { ...MS_CLAIMS, tid: MS_PERSONAL })).r).toMatchObject({ kind: 'personal' });
    expect((await identify(orgs, { ...MS_CLAIMS, tid: MS_PERSONAL })).r).toEqual({ refused: 'tenant_mismatch' });
    expect((await identify(guid, MS_CLAIMS)).r).toEqual({ refused: 'tenant_mismatch' });
    expect((await identify({ ...MS_APP, authority: MS_TENANT }, MS_CLAIMS)).r).toMatchObject({ kind: 'organisation' });
  });
});

describe('Google', () => {
  it('pins sub, shows the Gmail profile address; personal without hd, organisation with hd', async () => {
    const { r, t } = await identify(G_APP, G_CLAIMS);
    expect(r).toEqual({ pin: `g:${G_SUB}`, address: G_ADDRESS, kind: 'personal' });
    expect(t.providers.apiRequests('gmail.googleapis.com').map((x) => x.url.pathname)).toEqual([GMAIL_PROFILE_PATH]);
    expect((await identify(G_APP, { ...G_CLAIMS, hd: 'corp.example' })).r).toMatchObject({ kind: 'organisation' });
    expect((await identify(G_APP, { ...G_CLAIMS, iss: 'accounts.google.com' })).r).toMatchObject({ pin: `g:${G_SUB}` });
  });

  it('identity_unreadable: another audience or issuer, a non-numeric sub, no profile address', async () => {
    for (const claims of [{ ...G_CLAIMS, aud: 'other.apps.googleusercontent.com' }, { ...G_CLAIMS, iss: 'https://evil.example' }, { ...G_CLAIMS, sub: 'x1' }, null]) {
      expect((await identify(G_APP, claims)).r).toEqual({ refused: 'identity_unreadable' });
    }
    expect((await identify(G_APP, G_CLAIMS, { profile: { messagesTotal: 1 } })).r).toEqual({ refused: 'identity_unreadable' });
  });

  it('the email claim is never used as the address or the pin', async () => {
    expect((await identify(G_APP, { ...G_CLAIMS, email: 'claim@else.example' })).r).toEqual({ pin: `g:${G_SUB}`, address: G_ADDRESS, kind: 'personal' });
  });
});
