// The token vault (src/gateway/oauth/access.ts; S2 plan §3.6, §3.10, §3.12), over the scripted providers with the REAL
// egress and FakeState's `links` and `secrets` tables: refresh and rotation (compare-and-swap, a lost race, the failed
// write retried once, the newest token kept in the isolate), the cache keyed by account and linkId, single flight, every
// fail-closed check made BEFORE the stored token is used, the scope floor and the effective abilities, narrowing after a
// refresh, health notes, writes (no retry of POST or PATCH except once after a 401; outcome_unknown), the write status
// table row by row, and secrets never in logs or errors.
import { beforeEach, describe, expect, it } from 'vitest';
import type { LinkedHttpResponse } from '../../../../src/core/egress';
import { BridgeError } from '../../../../src/core/errors';
import {
  forgetAccessTokens, openRestVault, revokeStoredLink, statusError, writeIdempotent, writeStatusError, type RestVaultAccount, type VaultAbilities,
} from '../../../../src/gateway/oauth/access';
import { appCredentialsHint, signInAgainHint } from '../../../../src/gateway/oauth/providers';
import { linkBindingFor, openLink } from '../../../../src/gateway/oauth/seal';
import {
  G_APP, G_READ_SCOPES, G_SECRET, G_WRITE_SCOPES, GRAPH, GSCOPE, json, linkedDeps, MS_APP, MS_READ_SCOPES, MS_SECRET, MS_SEND_SCOPES, MS_TENANT, MS_OID,
  MS_WRITE_SCOPES, seedAppSecret, seedLink, type LinkedTestDeps,
} from './helpers';

const FOLDERS = '/v1.0/me/mailFolders?$top=1';
const LABELS = '/gmail/v1/users/me/labels';
const MSG = 'AAMkAGI2TG93AAA%3D';
const MS: RestVaultAccount = { account: 'work-ms', app: MS_APP };
const G: RestVaultAccount = { account: 'work-g', app: G_APP };
const READ: VaultAbilities = { write: false, send: false };
const WRITE: VaultAbilities = { write: true, send: false };
const SEND: VaultAbilities = { write: true, send: true };
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);

async function setup(o: { ms?: Parameters<typeof seedLink>[4] | null; g?: Parameters<typeof seedLink>[4] | null } = {}): Promise<LinkedTestDeps> {
  const t = linkedDeps();
  t.providers.route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders$/, () => json(200, { value: [] }));
  t.providers.route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels$/, () => json(200, { labels: [] }));
  await seedAppSecret(t.env, t.state, MS_APP);
  await seedAppSecret(t.env, t.state, G_APP);
  if (o.ms !== null) await seedLink(t.env, t.state, 'work-ms', MS_APP, o.ms ?? {});
  if (o.g !== null) await seedLink(t.env, t.state, 'work-g', G_APP, o.g ?? {});
  return t;
}

async function failure(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BridgeError) return e;
    throw e;
  }
  throw new Error('expected a BridgeError');
}

function res(status: number, body: unknown = {}, headers: Record<string, string> = {}): LinkedHttpResponse {
  return { status, headers: new Headers(headers), bytes: enc(JSON.stringify(body)) };
}

beforeEach(() => forgetAccessTokens());

describe('refresh and rotation', () => {
  it('a cold call refreshes once, rotates through linkRotate on the same link (same pin, newest token), and the next call reuses the cached token', async () => {
    const t = await setup();
    const before = (await t.state.linkGet('work-ms'))!;
    const vault = await openRestVault(t.deps, t.sctx, MS, READ);
    expect((await vault.get(FOLDERS))!.status).toBe(200);
    expect(t.providers.ms.refreshes).toBe(1);
    expect(t.state.calls.filter((c) => c.method === 'linkRotate').map((c) => [c.args[0], c.args[1]])).toEqual([['work-ms', before.linkId]]);
    const after = (await t.state.linkGet('work-ms'))!;
    expect(after.linkId).toBe(before.linkId);
    expect(after.sealed).not.toBe(before.sealed);
    expect(await openLink(t.env, await linkBindingFor('work-ms', MS_APP), after.sealed)).toEqual({ pin: `ms:${MS_TENANT}:${MS_OID}`, refreshToken: t.providers.ms.refresh });
    await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS);
    expect(t.providers.ms.refreshes).toBe(1);
    expect(t.state.calls.filter((c) => String(c.method).startsWith('linked'))).toEqual([]);
  });

  it('the refresh form: the stored scopes for Microsoft, the app client credentials, one secretGet per token request', async () => {
    const t = await setup({ ms: { scopes: [`${GRAPH}Mail.Read`, `${GRAPH}User.Read`] } });
    await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS);
    const [req] = t.providers.tokenRequests();
    expect(Object.fromEntries(new URLSearchParams(req!.body))).toEqual({
      grant_type: 'refresh_token', refresh_token: 'ms-refresh-0001',
      scope: 'offline_access https://graph.microsoft.com/Mail.Read https://graph.microsoft.com/User.Read', client_id: MS_APP.clientId, client_secret: MS_SECRET,
    });
    expect(t.state.callCount('secretGet')).toBe(1);
  });

  it('a provider that does not rotate (Google) stores nothing', async () => {
    const t = await setup();
    await (await openRestVault(t.deps, t.sctx, G, READ)).get(LABELS);
    expect(t.providers.g.refreshes).toBe(1);
    expect(t.state.callCount('linkRotate')).toBe(0);
  });

  it('a failed rotation write is retried once and then succeeds', async () => {
    const t = await setup();
    t.state.failNext('linkRotate', 1);
    await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS);
    expect(t.state.callCount('linkRotate')).toBe(2);
    const stored = (await t.state.linkGet('work-ms'))!;
    expect((await openLink(t.env, await linkBindingFor('work-ms', MS_APP), stored.sealed))!.refreshToken).toBe(t.providers.ms.refresh);
    expect(t.logs.join('\n')).not.toContain('rotate_store_failed');
  });

  it('two failed writes: logged as rotate_store_failed, and this isolate keeps using the newest token (never the stale one)', async () => {
    const t = await setup();
    t.state.failNext('linkRotate', 2);
    await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS);
    expect(t.state.callCount('linkRotate')).toBe(2);
    expect(t.logs.join('\n')).toContain('rotate_store_failed');
    // The store still holds the first token; the provider now only accepts the newest. Force a refresh.
    t.providers.revokeAccess('ms');
    const r = await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS);
    expect(r!.status).toBe(200);
    expect(t.providers.ms.refreshes).toBe(2);
    expect(t.logs.join('\n')).not.toContain('relink_required');
  });

  it('lost race: a new sign-in between the read and the rotation wins (compare-and-swap on the linkId)', async () => {
    const t = await setup();
    const old = (await t.state.linkGet('work-ms'))!;
    const vault = await openRestVault(t.deps, t.sctx, MS, READ);
    await seedLink(t.env, t.state, 'work-ms', MS_APP, { refreshToken: 'ms-refresh-0001' });
    const relinked = (await t.state.linkGet('work-ms'))!;
    expect((await vault.get(FOLDERS))!.status).toBe(200);
    expect(t.state.calls.filter((c) => c.method === 'linkRotate').map((c) => c.args[1])).toEqual([old.linkId]);
    expect(await t.state.linkGet('work-ms')).toEqual(relinked);
    expect(t.logs.join('\n')).toContain('rotate_superseded');
  });

  it('lost race: a sign-out between the read and the rotation is never undone', async () => {
    const t = await setup();
    const vault = await openRestVault(t.deps, t.sctx, MS, READ);
    await t.state.linkDelete('work-ms');
    await vault.get(FOLDERS);
    expect(t.state.callCount('linkRotate')).toBe(1);
    expect(await t.state.linkGet('work-ms')).toBeNull();
  });

  it('single flight: parallel requests of one call share one refresh (and one rotation)', async () => {
    const t = await setup();
    const vault = await openRestVault(t.deps, t.sctx, MS, READ);
    await Promise.all([vault.get(FOLDERS), vault.get(FOLDERS), vault.request(FOLDERS), vault.getJson(FOLDERS)]);
    expect(t.providers.ms.refreshes).toBe(1);
    expect(t.state.callCount('linkRotate')).toBe(1);
  });
});

describe('the access-token cache is keyed by account and linkId', () => {
  it('a new sign-in (new linkId) does not reuse the earlier link\'s cached token', async () => {
    const t = await setup();
    await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS);
    await seedLink(t.env, t.state, 'work-ms', MS_APP, { refreshToken: t.providers.ms.refresh });
    await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS);
    expect(t.providers.ms.refreshes).toBe(2);
  });

  it('another account never uses this account\'s cached token; forgetAccessTokens drops every token', async () => {
    const t = await setup();
    // The scripted provider keeps ONE current refresh token; with rotation, the second account's refresh would supersede
    // the first account's stored token. Rotation is not what this test is about.
    t.providers.ms.rotate = false;
    await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS);
    await seedLink(t.env, t.state, 'work-ms2', MS_APP, { refreshToken: t.providers.ms.refresh });
    await (await openRestVault(t.deps, t.sctx, { account: 'work-ms2', app: MS_APP }, READ)).get(FOLDERS);
    expect(t.providers.ms.refreshes).toBe(2);
    await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS);
    expect(t.providers.ms.refreshes).toBe(2);
    forgetAccessTokens();
    await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS);
    expect(t.providers.ms.refreshes).toBe(3);
  });
});

describe('fail closed before the token is used', () => {
  it('not signed in: disabled{account_not_linked}; state failure: internal{state_unavailable}', async () => {
    const t = await setup({ ms: null });
    expect((await failure(openRestVault(t.deps, t.sctx, MS, READ))).detail.reason).toBe('account_not_linked');
    t.state.failNext('linkGet');
    const e = await failure(openRestVault(t.deps, t.sctx, G, READ));
    expect([e.code, e.detail.reason]).toEqual(['internal', 'state_unavailable']);
  });

  const refusals: [string, () => Promise<LinkedTestDeps>, RestVaultAccount][] = [
    ['a link of another provider', async () => {
      const t = await setup({ ms: null });
      await seedLink(t.env, t.state, 'work-ms', G_APP);   // a google row under the Microsoft account
      return t;
    }, MS],
    ['a scope outside the universe', () => setup({ ms: { scopes: [...MS_SEND_SCOPES, `${GRAPH}Files.ReadWrite.All`] } }), MS],
    ['https://mail.google.com/ stored', () => setup({ g: { scopes: ['openid', 'https://mail.google.com/'] } }), G],
  ];
  for (const [what, make, acct] of refusals) {
    it(`${what}: disabled{relink_required}, no provider request`, async () => {
      const t = await make();
      const e = await failure(openRestVault(t.deps, t.sctx, acct, READ));
      expect([e.code, e.detail.reason]).toEqual(['disabled', 'relink_required']);
      expect(t.providers.requests).toEqual([]);
      expect(t.state.callCount('linkRotate')).toBe(0);
    });
  }

  it('a link sealed for another app or client id: relink_required, logged as unseal_failed, health noted failed, nothing sent', async () => {
    const t = await setup({ ms: null });
    await seedLink(t.env, t.state, 'work-ms', { ...MS_APP, clientId: 'ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee' });
    const vault = await openRestVault(t.deps, t.sctx, MS, READ);
    expect((await failure(vault.get(FOLDERS))).detail.reason).toBe('relink_required');
    expect(t.logs.join('\n')).toContain('unseal_failed');
    expect(t.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args)).toEqual([['work-ms', 'failed', 'oauth']]);
    expect(t.providers.requests).toEqual([]);
  });
});

describe('the scope floor and the effective abilities', () => {
  it('read-only scopes: a read call works, a write call is disabled{insufficient_scope} before any request', async () => {
    const t = await setup({ ms: { scopes: MS_READ_SCOPES }, g: { scopes: G_READ_SCOPES } });
    expect((await openRestVault(t.deps, t.sctx, MS, READ)).abilities).toEqual(READ);
    for (const acct of [MS, G]) {
      const e = await failure(openRestVault(t.deps, t.sctx, acct, WRITE));
      expect([e.code, e.detail.reason]).toEqual(['disabled', 'insufficient_scope']);
      expect(e.detail.hint).toMatch(/sign in to the account again/);
    }
    expect(t.providers.requests).toEqual([]);
  });

  it('no read scope at all: insufficient_scope even for a read', async () => {
    const t = await setup({ ms: { scopes: [`${GRAPH}User.Read`, 'openid'] } });
    expect((await failure(openRestVault(t.deps, t.sctx, MS, READ))).detail.reason).toBe('insufficient_scope');
  });

  it('send without Mail.Send (draft-only at sign-in): the call\'s send ability is dropped, write kept', async () => {
    const t = await setup({ ms: { scopes: MS_WRITE_SCOPES } });
    const v = await openRestVault(t.deps, t.sctx, MS, SEND);
    expect(v.abilities).toEqual({ write: true, send: false });
    expect(v.granted).toEqual({ read: true, write: true, send: false });
  });

  it('Google gmail.modify allows submission; Microsoft with Mail.Send too', async () => {
    const t = await setup();
    expect((await openRestVault(t.deps, t.sctx, G, SEND)).abilities).toEqual(SEND);
    expect((await openRestVault(t.deps, t.sctx, MS, SEND)).abilities).toEqual(SEND);
  });

  it('an over-scoped sign-in used by a read call still cannot write: the egress pin refuses, nothing is sent', async () => {
    const t = await setup();
    const v = await openRestVault(t.deps, t.sctx, MS, READ);
    await v.get(FOLDERS);
    const before = t.providers.requests.length;
    const e = await failure(v.request(`/v1.0/me/messages/${MSG}`, { method: 'PATCH', body: enc('{"isRead":true}'), bodyType: 'json' }));
    expect([e.code, e.detail.reason]).toEqual(['internal', 'linked_ability']);
    expect(t.providers.requests.length).toBe(before);
  });

  it('a write switched off keeps the stored sign-in unchanged (the vault never downgrades a link)', async () => {
    const t = await setup();
    const before = (await t.state.linkGet('work-ms'))!;
    await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS);
    expect((await t.state.linkGet('work-ms'))!.scopes).toEqual(before.scopes);
    expect(t.state.callCount('linkScopesSet')).toBe(0);
    expect(t.state.callCount('linkDelete')).toBe(0);
  });
});

describe('narrowing after a refresh, and health notes', () => {
  it('a refresh reporting fewer mail scopes narrows the stored scopes (linkScopesSet on the same linkId)', async () => {
    const t = await setup({ g: { scopes: ['openid', `${GSCOPE}gmail.readonly`, `${GSCOPE}gmail.modify`] } });
    t.providers.g.refreshScope = G_READ_SCOPES.join(' ');
    const link = (await t.state.linkGet('work-g'))!;
    expect((await (await openRestVault(t.deps, t.sctx, G, READ)).get(LABELS))!.status).toBe(200);
    expect(t.state.calls.filter((c) => c.method === 'linkScopesSet').map((c) => c.args)).toEqual([['work-g', link.linkId, [`${GSCOPE}gmail.readonly`, 'openid'].sort()]]);
    expect((await t.state.linkGet('work-g'))!.scopes).toEqual([`${GSCOPE}gmail.readonly`, 'openid'].sort());
  });

  it('a wider reported scope is not a narrowing (Mail.ReadWrite reported for a stored Mail.Read)', async () => {
    const t = await setup({ ms: { scopes: MS_READ_SCOPES } });
    await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS);
    expect(t.state.callCount('linkScopesSet')).toBe(0);
  });

  it('a narrowed grant fails the floor of a write call after the refresh', async () => {
    const t = await setup();
    t.providers.ms.refreshScope = [`${GRAPH}Mail.Read`, `${GRAPH}User.Read`].join(' ');
    const v = await openRestVault(t.deps, t.sctx, MS, WRITE);
    const e = await failure(v.request(`/v1.0/me/messages/${MSG}`, { method: 'PATCH', body: enc('{"isRead":true}'), bodyType: 'json' }));
    expect(e.detail.reason).toBe('insufficient_scope');
    expect((await t.state.linkGet('work-ms'))!.scopes).not.toContain(`${GRAPH}Mail.ReadWrite`);
    expect(t.providers.apiRequests('graph.microsoft.com')).toEqual([]);
  });

  it('one noteAuthFor ok after each refresh; failed after a refused grant (invalid_grant)', async () => {
    const t = await setup();
    await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS);
    expect(t.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args)).toEqual([['work-ms', 'ok', 'oauth']]);
    t.providers.g.refuse = 'invalid_grant';
    const e = await failure((await openRestVault(t.deps, t.sctx, G, READ)).get(LABELS));
    expect([e.code, e.detail.reason]).toEqual(['upstream_auth_failed', 'relink_required']);
    expect(t.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args)).toEqual([['work-ms', 'ok', 'oauth'], ['work-g', 'failed', 'oauth']]);
  });

  it('a failing health note never fails the call', async () => {
    const t = await setup();
    t.state.failNext('noteAuthFor');
    expect((await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS))!.status).toBe(200);
    expect(t.logs.join('\n')).toContain('health_note_failed');
  });
});

describe('writes: no retry of POST or PATCH except once after a 401', () => {
  it('a 5xx on a POST (move) is sent once and answers outcome_unknown', async () => {
    const t = await setup();
    let n = 0;
    t.providers.route('graph.microsoft.com', /\/move$/, () => { n++; return json(503, { error: { code: 'ServiceUnavailable' } }); }, 'POST');
    const v = await openRestVault(t.deps, t.sctx, MS, WRITE);
    const e = await failure(v.request(`/v1.0/me/messages/${MSG}/move`, { method: 'POST', body: enc('{"destinationId":"archive"}'), bodyType: 'json' }));
    expect(e.code).toBe('outcome_unknown');
    expect(n).toBe(1);
  });

  it('a 5xx on a PATCH and on Gmail modify is sent once and answers upstream_unavailable (idempotent)', async () => {
    const t = await setup();
    let n = 0;
    t.providers.route('graph.microsoft.com', /^\/v1\.0\/me\/messages\/[^/]+$/, () => { n++; return json(500, {}); }, 'PATCH');
    t.providers.route('gmail.googleapis.com', /\/modify$/, () => { n++; return json(502, {}); }, 'POST');
    const e1 = await failure((await openRestVault(t.deps, t.sctx, MS, WRITE)).request(`/v1.0/me/messages/${MSG}`, { method: 'PATCH', body: enc('{"isRead":true}'), bodyType: 'json' }));
    const e2 = await failure((await openRestVault(t.deps, t.sctx, G, WRITE)).request('/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5/modify', { method: 'POST', body: enc('{"addLabelIds":["STARRED"]}'), bodyType: 'json' }));
    expect([e1.code, e2.code]).toEqual(['upstream_unavailable', 'upstream_unavailable']);
    expect(n).toBe(2);
  });

  it('a 429 on a write is never retried', async () => {
    const t = await setup();
    let n = 0;
    t.providers.route('gmail.googleapis.com', /\/messages\/send$/, () => { n++; return json(429, {}, { 'Retry-After': '120' }); }, 'POST');
    const e = await failure((await openRestVault(t.deps, t.sctx, G, SEND)).request('/gmail/v1/users/me/messages/send', { method: 'POST', body: enc('{"raw":"eA"}'), bodyType: 'json' }));
    expect([e.code, e.detail.reason, e.detail.retryAfterSec]).toEqual(['rate_limited', 'gmail_send_limit', 120]);
    expect(n).toBe(1);
  });

  it('a network failure or timeout after a POST is outcome_unknown, sent once', async () => {
    const t = await setup();
    let n = 0;
    t.providers.route('graph.microsoft.com', /^\/v1\.0\/me\/messages$/, () => { n++; throw new TypeError('socket hang up'); }, 'POST');
    const e = await failure((await openRestVault(t.deps, t.sctx, MS, WRITE)).request('/v1.0/me/messages', { method: 'POST', body: enc('TUlNRQ=='), bodyType: 'mime-base64' }));
    expect([e.code, e.detail.reason]).toEqual(['outcome_unknown', 'm365_write_unknown']);
    expect(n).toBe(1);
  });

  it('a 401 on a POST refreshes once and sends again once; a second 401 is relink_required', async () => {
    const t = await setup();
    const v = await openRestVault(t.deps, t.sctx, MS, WRITE);
    await v.get(FOLDERS);
    let n = 0;
    t.providers.route('graph.microsoft.com', /^\/v1\.0\/me\/messages$/, () => { n++; return json(201, { id: 'new-draft' }); }, 'POST');
    t.providers.revokeAccess('ms');
    const r = await v.request('/v1.0/me/messages', { method: 'POST', body: enc('TUlNRQ=='), bodyType: 'mime-base64' });
    expect(r.status).toBe(201);
    expect(n).toBe(1);
    expect(t.providers.ms.refreshes).toBe(2);
    t.providers.route('graph.microsoft.com', /^\/v1\.0\/me\/messages$/, () => { n++; return json(401, {}); }, 'POST');
    const e = await failure(v.request('/v1.0/me/messages', { method: 'POST', body: enc('TUlNRQ=='), bodyType: 'mime-base64' }));
    expect([e.code, e.detail.reason]).toEqual(['upstream_auth_failed', 'relink_required']);
    expect(n).toBe(3);
  });

  it('the request body and content type reach the provider as given; reads keep their one transient retry', async () => {
    const t = await setup();
    let seen = '';
    t.providers.route('graph.microsoft.com', /\/move$/, (r) => { seen = `${r.headers.get('Content-Type')} ${r.body}`; return json(201, { id: 'moved' }); }, 'POST');
    const v = await openRestVault(t.deps, t.sctx, MS, WRITE);
    expect((await v.request(`/v1.0/me/messages/${MSG}/move`, { method: 'POST', body: enc('{"destinationId":"archive"}'), bodyType: 'json' })).status).toBe(201);
    expect(seen).toBe('application/json {"destinationId":"archive"}');
    let reads = 0;
    t.providers.route('graph.microsoft.com', /^\/v1\.0\/me\/messages$/, () => (++reads === 1 ? json(503, {}) : json(200, { value: [] })));
    expect((await v.request('/v1.0/me/messages')).status).toBe(200);
    expect(reads).toBe(2);
  });
});

describe('writeStatusError (plan §3.10), row by row', () => {
  const P = '/v1.0/me/messages/x/move';
  const rows: [string, LinkedHttpResponse, 'm365' | 'gmail', 'POST' | 'PATCH', string, string, string | undefined][] = [
    ['400', res(400), 'm365', 'POST', P, 'unsupported', 'm365_rejected'],
    ['401', res(401), 'gmail', 'POST', '/gmail/v1/users/me/drafts', 'upstream_auth_failed', 'relink_required'],
    ['403 ErrorAccessDenied', res(403, { error: { code: 'ErrorAccessDenied' } }), 'm365', 'POST', P, 'disabled', 'insufficient_scope'],
    ['403 insufficientPermissions', res(403, { error: { code: 403, errors: [{ reason: 'insufficientPermissions' }] } }), 'gmail', 'POST', '/gmail/v1/users/me/drafts', 'disabled', 'insufficient_scope'],
    ['403 domainPolicy', res(403, { error: { code: 403, errors: [{ reason: 'domainPolicy' }] } }), 'gmail', 'POST', '/gmail/v1/users/me/drafts', 'upstream_auth_failed', 'admin_blocked'],
    ['403 other', res(403, { error: { code: 'Forbidden' } }), 'm365', 'PATCH', '/v1.0/me/messages/x', 'upstream_auth_failed', 'linked_forbidden'],
    ['404', res(404), 'm365', 'POST', P, 'not_found', undefined],
    ['410', res(410), 'gmail', 'POST', '/gmail/v1/users/me/messages/abcdef/trash', 'not_found', undefined],
    ['409', res(409), 'm365', 'PATCH', '/v1.0/me/messages/x', 'conflict', undefined],
    ['412', res(412), 'm365', 'PATCH', '/v1.0/me/messages/x', 'conflict', undefined],
    ['413', res(413), 'm365', 'POST', '/v1.0/me/messages', 'too_large', undefined],
    ['429 Graph', res(429), 'm365', 'POST', P, 'rate_limited', 'm365_throttled'],
    ['429 Gmail send', res(429), 'gmail', 'POST', '/gmail/v1/users/me/messages/send', 'rate_limited', 'gmail_send_limit'],
    ['429 Gmail modify', res(429), 'gmail', 'POST', '/gmail/v1/users/me/messages/abcdef/modify', 'rate_limited', 'gmail_throttled'],
    ['500 PATCH', res(500), 'm365', 'PATCH', '/v1.0/me/messages/x', 'upstream_unavailable', 'm365_status'],
    ['503 Gmail trash', res(503), 'gmail', 'POST', '/gmail/v1/users/me/messages/abcdef/trash', 'upstream_unavailable', 'gmail_status'],
    ['500 draft create', res(500), 'm365', 'POST', '/v1.0/me/messages', 'outcome_unknown', 'm365_write_unknown'],
    ['502 move', res(502), 'm365', 'POST', P, 'outcome_unknown', 'm365_write_unknown'],
    ['504 Gmail send', res(504), 'gmail', 'POST', '/gmail/v1/users/me/messages/send', 'outcome_unknown', 'gmail_write_unknown'],
    ['503 Graph send', res(503), 'm365', 'POST', '/v1.0/me/messages/x/send', 'outcome_unknown', 'm365_write_unknown'],
  ];
  for (const [name, r, p, m, path, codeWant, reason] of rows) {
    it(name, () => {
      const e = writeStatusError(p, m, path, r);
      expect([e.code, e.detail.reason]).toEqual([codeWant, reason]);
    });
  }

  it('never carries provider text; Retry-After is kept when well-formed', () => {
    const e = writeStatusError('m365', 'POST', P, res(403, { error: { code: 'Forbidden', message: 'secret-looking provider text' } }));
    expect(JSON.stringify(e.detail)).not.toContain('secret-looking');
    expect(writeStatusError('m365', 'POST', P, res(429, {}, { 'Retry-After': '30' })).detail.retryAfterSec).toBe(30);
  });

  it('writeIdempotent: PATCH, Gmail modify and trash only', () => {
    expect(writeIdempotent('PATCH', '/v1.0/me/messages/x')).toBe(true);
    expect(writeIdempotent('POST', '/gmail/v1/users/me/messages/abcdef/modify')).toBe(true);
    expect(writeIdempotent('POST', '/gmail/v1/users/me/messages/abcdef/trash')).toBe(true);
    for (const p of ['/v1.0/me/messages', '/v1.0/me/messages/x/move', '/v1.0/me/messages/x/send', '/gmail/v1/users/me/drafts', '/gmail/v1/users/me/messages/send']) {
      expect(writeIdempotent('POST', p), p).toBe(false);
    }
  });
});

describe('revokeStoredLink (account removal)', () => {
  it('Google: opens the stored link with the app and revokes its refresh token; the row is left to the purge', async () => {
    const t = await setup();
    expect(await revokeStoredLink(t.deps, 'work-g', G_APP, [])).toBe('revoked');
    expect(t.providers.g.revoked).toEqual(['g-refresh-0001']);
    expect(await t.state.linkGet('work-g')).not.toBeNull();
  });

  it('Microsoft: unsupported (nothing sent); nothing stored: none; another client id: unopenable', async () => {
    const t = await setup();
    expect(await revokeStoredLink(t.deps, 'work-ms', MS_APP, [])).toBe('unsupported');
    expect(await revokeStoredLink(t.deps, 'nobody', G_APP, [])).toBe('none');
    expect(await revokeStoredLink(t.deps, 'work-g', { ...G_APP, clientId: '999-other.apps.googleusercontent.com' }, [])).toBe('unopenable');
    expect(t.providers.requests).toEqual([]);
  });

  // S2 fix pass B-3: Google revokes the user's whole grant to the project, so a second panel account signed in to the SAME
  // Google identity (a read-only one beside a writable one, say) would be signed out too.
  const revokes = (t: LinkedTestDeps): number => t.providers.requests.filter((r) => r.url.pathname === '/revoke').length;

  it('another account holding the same identity pin: shared, nothing sent to the revoke endpoint, that account keeps working', async () => {
    const t = await setup();
    await seedLink(t.env, t.state, 'work-g-ro', G_APP, { scopes: G_READ_SCOPES });   // the same `g:<sub>` pin
    const others = [{ account: 'work-ms', app: MS_APP }, { account: 'work-g-ro', app: G_APP }, { account: 'work-g', app: G_APP }];
    expect(await revokeStoredLink(t.deps, 'work-g', G_APP, others)).toBe('shared');
    expect(revokes(t)).toBe(0);
    expect(t.providers.g.revoked).toEqual([]);
    expect((await (await openRestVault(t.deps, t.sctx, { account: 'work-g-ro', app: G_APP }, READ)).get(LABELS))!.status).toBe(200);
  });

  it('another account of another Google identity: revoked', async () => {
    const t = await setup();
    await seedLink(t.env, t.state, 'other-g', G_APP, { pin: 'g:222333444', refreshToken: 'g-refresh-other1' });
    expect(await revokeStoredLink(t.deps, 'work-g', G_APP, [{ account: 'other-g', app: G_APP }, { account: 'work-ms', app: MS_APP }])).toBe('revoked');
    expect(revokes(t)).toBe(1);
    expect(t.providers.g.revoked).toEqual(['g-refresh-0001']);
  });

  it('another account whose link does not open with its own binding (another client id), or is not signed in: not shared, revoked', async () => {
    const t = await setup();
    await seedLink(t.env, t.state, 'stale-g', { ...G_APP, clientId: '999-other.apps.googleusercontent.com' });   // same pin, other client id
    expect(await revokeStoredLink(t.deps, 'work-g', G_APP, [{ account: 'stale-g', app: G_APP }, { account: 'nobody', app: G_APP }])).toBe('revoked');
    expect(revokes(t)).toBe(1);
  });

  it('another account\'s link cannot be read (state failure): failed, nothing sent', async () => {
    const t = await setup();
    const linkGet = t.state.linkGet.bind(t.state);
    t.state.linkGet = async (account: string) => {
      if (account === 'work-g-ro') throw new Error('state unavailable');
      return linkGet(account);
    };
    expect(await revokeStoredLink(t.deps, 'work-g', G_APP, [{ account: 'work-g-ro', app: G_APP }])).toBe('failed');
    expect(revokes(t)).toBe(0);
  });
});

describe('S2 fix pass: the provider refusing the APP (B-2)', () => {
  for (const err of ['invalid_client', 'unauthorized_client']) {
    it(`${err} at refresh: upstream_auth_failed{app_credentials_rejected} with the Provider apps hint, health noted app_rejected (never failed)`, async () => {
      const t = await setup();
      t.providers.g.refuse = err;
      const e = await failure((await openRestVault(t.deps, t.sctx, G, READ)).get(LABELS));
      expect([e.code, e.detail.reason]).toEqual(['upstream_auth_failed', 'app_credentials_rejected']);
      expect(e.detail.hint).toBe(appCredentialsHint('gmail'));
      expect(t.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args)).toEqual([['work-g', 'app_rejected', 'oauth']]);
      expect((await t.state.healthFor(['work-g']))[0]).toMatchObject({ lastErrorCode: 'app_credentials_rejected', lastOkAt: null });
    });
  }

  it('a Durable Object that refuses the new outcome (deploy skew: S1a code): one warn line, and the call keeps its own error', async () => {
    const t = await setup();
    t.providers.ms.refuse = 'invalid_client';
    const real = t.state.noteAuthFor.bind(t.state);
    t.state.noteAuthFor = async (account, outcome, fp) => {
      if (outcome === 'app_rejected') throw new BridgeError('internal', { reason: 'invalid_argument' });
      return real(account, outcome, fp);
    };
    const e = await failure((await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS));
    expect([e.code, e.detail.reason]).toEqual(['upstream_auth_failed', 'app_credentials_rejected']);
    expect(t.logs.filter((l) => l.includes('health_note_failed'))).toHaveLength(1);
  });
});

describe('S2 fix pass: a write whose request went out (B-4)', () => {
  it('an answer over the size cap after a non-idempotent POST (draft create) is outcome_unknown, sent once', async () => {
    const t = await setup();
    let n = 0;
    t.providers.route('graph.microsoft.com', /^\/v1\.0\/me\/messages$/, () => { n++; return json(201, { id: 'new-draft', body: 'x'.repeat(4096) }); }, 'POST');
    const v = await openRestVault(t.deps, t.sctx, MS, WRITE);
    const e = await failure(v.request('/v1.0/me/messages', { method: 'POST', body: enc('TUlNRQ=='), bodyType: 'mime-base64', maxBytes: 256 }));
    expect([e.code, e.detail.reason]).toEqual(['outcome_unknown', 'm365_write_unknown']);
    expect(n).toBe(1);
    expect(t.logs.join('\n')).toContain('write_unknown');
  });

  it('a refused redirect after a non-idempotent POST (move, Gmail send) is outcome_unknown', async () => {
    const t = await setup();
    t.providers.route('graph.microsoft.com', /\/move$/, () => new Response(null, { status: 302, headers: { Location: 'https://graph.microsoft.com/v1.0/me' } }), 'POST');
    t.providers.route('gmail.googleapis.com', /\/messages\/send$/, () => new Response(null, { status: 307, headers: { Location: 'https://evil.example/' } }), 'POST');
    const e1 = await failure((await openRestVault(t.deps, t.sctx, MS, WRITE)).request(`/v1.0/me/messages/${MSG}/move`, { method: 'POST', body: enc('{"destinationId":"archive"}'), bodyType: 'json' }));
    const e2 = await failure((await openRestVault(t.deps, t.sctx, G, SEND)).request('/gmail/v1/users/me/messages/send', { method: 'POST', body: enc('{"raw":"eA"}'), bodyType: 'json' }));
    expect([e1.code, e1.detail.reason, e2.code, e2.detail.reason]).toEqual(['outcome_unknown', 'm365_write_unknown', 'outcome_unknown', 'gmail_write_unknown']);
  });

  it('an idempotent write keeps the error as raised (PATCH over the cap: too_large{graph_response})', async () => {
    const t = await setup();
    t.providers.route('graph.microsoft.com', /^\/v1\.0\/me\/messages\/[^/]+$/, () => json(200, { id: 'x', body: 'x'.repeat(4096) }), 'PATCH');
    const e = await failure((await openRestVault(t.deps, t.sctx, MS, WRITE)).request(`/v1.0/me/messages/${MSG}`, { method: 'PATCH', body: enc('{"isRead":true}'), bodyType: 'json', maxBytes: 256 }));
    expect([e.code, e.detail.reason]).toEqual(['too_large', 'graph_response']);
  });

  it('failures BEFORE dispatch stay definite: a refused path, a body too large to send, an ability refused, a spent budget; nothing sent', async () => {
    const t = await setup();
    const v = await openRestVault(t.deps, t.sctx, MS, WRITE);
    await v.get(FOLDERS);   // a cached token: what follows sends nothing before its own failure
    const before = t.providers.apiRequests('graph.microsoft.com').length;
    const path = await failure(v.request('/v1.0/me/messages/a%25b/move', { method: 'POST', body: enc('{"destinationId":"archive"}'), bodyType: 'json' }));
    expect(path.code).toBe('internal');
    const big = await failure(v.request('/v1.0/me/messages', { method: 'POST', body: new Uint8Array(4_000_004).fill(0x41), bodyType: 'mime-base64' }));
    expect([big.code, big.detail.reason]).toEqual(['too_large', 'linked_request']);
    const send = await failure(v.request(`/v1.0/me/messages/${MSG}/send`, { method: 'POST', bodyType: 'empty' }));
    expect([send.code, send.detail.reason]).toEqual(['internal', 'linked_ability']);
    (t.sctx as { deadlineAt: number }).deadlineAt = Date.now() + 100;
    const late = await failure(v.request('/v1.0/me/messages', { method: 'POST', body: enc('TUlNRQ=='), bodyType: 'mime-base64' }));
    expect([late.code, late.detail.reason]).toEqual(['upstream_unavailable', 'deadline']);
    expect(t.providers.apiRequests('graph.microsoft.com').length).toBe(before);
  });
});

describe('S2 fix pass: 403s that are not a missing permission (B-5)', () => {
  const gmailRate = (reason: string) => res(403, { error: { code: 403, errors: [{ domain: 'usageLimits', reason }] } });

  it('Gmail 403 rateLimitExceeded, userRateLimitExceeded, dailyLimitExceeded: rate_limited (reads and writes), never a sign-in again', () => {
    for (const reason of ['rateLimitExceeded', 'userRateLimitExceeded', 'dailyLimitExceeded']) {
      const read = statusError('gmail', gmailRate(reason));
      expect([read.code, read.detail.reason], reason).toEqual(['rate_limited', 'gmail_throttled']);
      const modify = writeStatusError('gmail', 'POST', '/gmail/v1/users/me/messages/abcdef/modify', gmailRate(reason));
      expect([modify.code, modify.detail.reason], reason).toEqual(['rate_limited', 'gmail_throttled']);
      const draft = writeStatusError('gmail', 'POST', '/gmail/v1/users/me/drafts', gmailRate(reason), { write: true, send: true });
      expect([draft.code, draft.detail.reason], reason).toEqual(['rate_limited', 'gmail_throttled']);
      // Gmail's send keeps the send-limit reason, exactly as a 429 there.
      const send = writeStatusError('gmail', 'POST', '/gmail/v1/users/me/messages/send', gmailRate(reason));
      expect([send.code, send.detail.reason], reason).toEqual(['rate_limited', 'gmail_send_limit']);
    }
    const withRetry = { ...gmailRate('userRateLimitExceeded'), headers: new Headers({ 'Retry-After': '30' }) };
    expect(statusError('gmail', withRetry).detail.retryAfterSec).toBe(30);
    // Any other 403 is unchanged.
    expect(statusError('gmail', res(403, { error: { code: 403, errors: [{ reason: 'forbidden' }] } })).detail.reason).toBe('linked_forbidden');
  });

  it('through the vault: a Gmail read answering 403 userRateLimitExceeded is rate_limited, and no health is noted failed', async () => {
    const t = await setup();
    t.providers.route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels$/, () => json(403, { error: { code: 403, errors: [{ reason: 'userRateLimitExceeded' }] } }));
    const e = await failure((await openRestVault(t.deps, t.sctx, G, READ)).get(LABELS));
    expect([e.code, e.detail.reason]).toEqual(['rate_limited', 'gmail_throttled']);
    expect(t.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args[1])).toEqual(['ok']);
  });

  it('Graph ErrorAccessDenied on a write the stored sign-in allows: one folder or item refused, linked_forbidden without the sign-in again hint', () => {
    const denied = res(403, { error: { code: 'ErrorAccessDenied' } });
    const e = writeStatusError('m365', 'POST', '/v1.0/me/messages/x/move', denied, { write: true, send: false });
    expect([e.code, e.detail.reason]).toEqual(['upstream_auth_failed', 'linked_forbidden']);
    expect(e.detail.hint).not.toBe(signInAgainHint('m365'));
    expect(writeStatusError('m365', 'PATCH', '/v1.0/me/messages/x', denied, { write: true, send: false }).detail.reason).toBe('linked_forbidden');
    expect(writeStatusError('m365', 'POST', '/v1.0/me/messages/x/send', denied, { write: true, send: true }).detail.reason).toBe('linked_forbidden');
    // The stored sign-in does not hold what the write needs: still insufficient_scope (sign in again).
    expect(writeStatusError('m365', 'POST', '/v1.0/me/messages/x/send', denied, { write: true, send: false }).detail.reason).toBe('insufficient_scope');
    expect(writeStatusError('m365', 'POST', '/v1.0/me/messages/x/move', denied, { write: false, send: false }).detail.reason).toBe('insufficient_scope');
    // Gmail's insufficientPermissions is about the token itself: unchanged.
    expect(writeStatusError('gmail', 'POST', '/gmail/v1/users/me/drafts', res(403, { error: { errors: [{ reason: 'insufficientPermissions' }] } }), { write: true, send: true }).detail.reason).toBe('insufficient_scope');
  });

  it('through the vault: a move into a folder Graph denies, with Mail.ReadWrite stored, is linked_forbidden; a READ denied is never insufficient_scope', async () => {
    const t = await setup();
    t.providers.route('graph.microsoft.com', /\/move$/, () => json(403, { error: { code: 'ErrorAccessDenied' } }), 'POST');
    t.providers.route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders\/shared-x\/messages$/, () => json(403, { error: { code: 'ErrorAccessDenied' } }));
    const v = await openRestVault(t.deps, t.sctx, MS, WRITE);
    const e = await failure(v.request(`/v1.0/me/messages/${MSG}/move`, { method: 'POST', body: enc('{"destinationId":"shared-x"}'), bodyType: 'json' }));
    expect([e.code, e.detail.reason]).toEqual(['upstream_auth_failed', 'linked_forbidden']);
    const r = await failure(v.get('/v1.0/me/mailFolders/shared-x/messages'));
    expect([r.code, r.detail.reason]).toEqual(['upstream_auth_failed', 'linked_forbidden']);
    expect((await v.request('/v1.0/me/mailFolders/shared-x/messages')).status).toBe(403);   // raw: the connector maps it
  });
});

describe('secrets never leave', () => {
  it('no log line or error carries a client secret, a refresh token or an access token', async () => {
    const t = await setup();
    await (await openRestVault(t.deps, t.sctx, MS, READ)).get(FOLDERS);
    t.providers.g.refuse = 'invalid_grant';
    const e = await failure((await openRestVault(t.deps, t.sctx, G, READ)).get(LABELS));
    const all = `${t.logs.join('\n')}\n${JSON.stringify(e)}\n${JSON.stringify(e.detail)}`;
    for (const s of [MS_SECRET, G_SECRET, 'ms-refresh-', 'g-refresh-', 'ms-access-', 'AADSTS']) expect(all, s).not.toContain(s);
    // And no stored row holds a plaintext token.
    expect(JSON.stringify(await t.state.linkGet('work-ms'))).not.toContain('ms-refresh-');
  });

  it('the scopes kept are the granted ones (sanity for the fixtures)', () => {
    expect(G_WRITE_SCOPES).toContain(`${GSCOPE}gmail.modify`);
  });
});
