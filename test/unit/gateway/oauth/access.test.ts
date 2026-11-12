// The token vault (src/gateway/oauth/access.ts; GATEWAY-P4b plan §3 "Vault"), over FakeLinked with the REAL egress and
// FakeState's `links` table: refresh, rotation by compare-and-swap (including a lost race), the cache keyed by account
// and linkId, single-flight refresh within one call, and every fail-closed check made BEFORE the stored token is used
// (provider, address, read-only scopes). The rows used for the refusals carry a valid sealed token, so skipping a check
// would show up as a provider request.
import { beforeEach, describe, expect, it } from 'vitest';
import { BridgeError } from '../../../../src/core/errors';
import type { LinkProvider } from '../../../../src/core/state';
import { forgetAccessTokens, linkedAccountFor, openVault, type VaultAccount } from '../../../../src/gateway/oauth/access';
import { storedScopesAllowed } from '../../../../src/gateway/oauth/providers';
import { openToken, sealToken } from '../../../../src/gateway/oauth/seal';
import { FakeLinked, GMAIL_ADDRESS, json, LINKED_ENV, linkDirect, M365_ADDRESS } from '../../../fakes/fake-linked';
import { createTestDeps, type TestDeps } from '../../../fakes/test-deps';

const FOLDERS = '/v1.0/me/mailFolders?$top=1';
const M365: VaultAccount = { account: 'm365', kind: 'm365', address: M365_ADDRESS };
const GMAIL: VaultAccount = { account: 'gmail', kind: 'gmail', address: GMAIL_ADDRESS };
const READ_SCOPES = ['https://graph.microsoft.com/Mail.Read', 'https://graph.microsoft.com/User.Read'];

function setup(env = {}): { t: TestDeps; fake: FakeLinked } {
  const fake = new FakeLinked();
  fake.route('graph.microsoft.com', /^\/v1\.0\/me\/mailFolders$/, () => json(200, { value: [] }));
  fake.route('gmail.googleapis.com', /^\/gmail\/v1\/users\/me\/labels$/, () => json(200, { labels: [] }));
  const t = createTestDeps({ env: { ...LINKED_ENV, ...env }, fetch: fake.fetch });
  return { t, fake };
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

/** A row in `links` with a VALID sealed refresh token for exactly the binding it names. */
async function putLink(t: TestDeps, fake: FakeLinked, o: { account?: string; provider?: LinkProvider; address?: string; scopes?: string[] } = {}): Promise<void> {
  const account = o.account ?? 'm365';
  const provider = o.provider ?? 'microsoft';
  const address = o.address ?? M365_ADDRESS;
  const sealed = await sealToken(t.env, { account, provider, address }, fake.tokens.m365.refresh);
  await t.state.linkPut(account, provider, address, sealed, o.scopes ?? READ_SCOPES);
}

beforeEach(() => forgetAccessTokens());

describe('refresh and rotation', () => {
  it('a cold call refreshes once, rotates through linkRotate on the same link, and the next call reuses the cached token', async () => {
    const { t, fake } = setup();
    await linkDirect(t.env, t.state, fake, 'm365');
    const before = (await t.state.linkGet('m365'))!;
    const api = await openVault(t.deps, t.sctx, M365);
    expect((await api.get(FOLDERS))!.status).toBe(200);
    expect(fake.tokens.m365.refreshes).toBe(1);
    const rotate = t.state.calls.filter((c) => c.method === 'linkRotate');
    expect(rotate.map((c) => [c.args[0], c.args[1]])).toEqual([['m365', before.linkId]]);
    const after = (await t.state.linkGet('m365'))!;
    expect(after.linkId).toBe(before.linkId);
    expect(after.sealed).not.toBe(before.sealed);
    expect(await openToken(t.env, { account: 'm365', provider: 'microsoft', address: M365_ADDRESS }, after.sealed)).toBe(fake.tokens.m365.refresh);
    await (await openVault(t.deps, t.sctx, M365)).get(FOLDERS);
    expect(fake.tokens.m365.refreshes).toBe(1);
    // The legacy linked-account methods are never called.
    expect(t.state.calls.filter((c) => String(c.method).startsWith('linked'))).toEqual([]);
  });

  it('a provider that does not rotate (Gmail) stores nothing', async () => {
    const { t, fake } = setup();
    await linkDirect(t.env, t.state, fake, 'gmail');
    await (await openVault(t.deps, t.sctx, GMAIL)).get('/gmail/v1/users/me/labels');
    expect(fake.tokens.gmail.refreshes).toBe(1);
    expect(t.state.callCount('linkRotate')).toBe(0);
  });

  it('lost race: a re-link between the read and the rotation wins (compare-and-swap on the linkId), and the newer link is kept', async () => {
    const { t, fake } = setup();
    await linkDirect(t.env, t.state, fake, 'm365');
    const old = (await t.state.linkGet('m365'))!;
    const api = await openVault(t.deps, t.sctx, M365);
    await linkDirect(t.env, t.state, fake, 'm365');   // a re-link: new linkId, new sealed token
    const relinked = (await t.state.linkGet('m365'))!;
    expect(relinked.linkId).not.toBe(old.linkId);
    expect((await api.get(FOLDERS))!.status).toBe(200);
    expect(t.state.calls.filter((c) => c.method === 'linkRotate').map((c) => c.args[1])).toEqual([old.linkId]);
    expect(await t.state.linkGet('m365')).toEqual(relinked);
    expect(t.logs.join('\n')).toContain('rotate_superseded');
  });

  it('lost race: an unlink between the read and the rotation is never undone', async () => {
    const { t, fake } = setup();
    await linkDirect(t.env, t.state, fake, 'm365');
    const api = await openVault(t.deps, t.sctx, M365);
    await t.state.linkDelete('m365');
    await api.get(FOLDERS);
    expect(t.state.callCount('linkRotate')).toBe(1);
    expect(await t.state.linkGet('m365')).toBeNull();
    expect(t.state.callCount('linkPut')).toBe(1);   // only the seeding
  });

  it('single flight: parallel requests of one call share one refresh (and one rotation)', async () => {
    const { t, fake } = setup();
    await linkDirect(t.env, t.state, fake, 'm365');
    const api = await openVault(t.deps, t.sctx, M365);
    const res = await Promise.all([api.get(FOLDERS), api.get(FOLDERS), api.get(FOLDERS), api.getJson(FOLDERS)]);
    expect(res).toHaveLength(4);
    expect(fake.tokens.m365.refreshes).toBe(1);
    expect(t.state.callCount('linkRotate')).toBe(1);
  });
});

describe('the access-token cache is keyed by account and linkId', () => {
  it('a re-link (new linkId) does not reuse the earlier link\'s cached token', async () => {
    const { t, fake } = setup();
    await linkDirect(t.env, t.state, fake, 'm365');
    await (await openVault(t.deps, t.sctx, M365)).get(FOLDERS);
    await linkDirect(t.env, t.state, fake, 'm365');
    await (await openVault(t.deps, t.sctx, M365)).get(FOLDERS);
    expect(fake.tokens.m365.refreshes).toBe(2);
  });

  it('another account never uses this account\'s cached token', async () => {
    const { t, fake } = setup();
    await linkDirect(t.env, t.state, fake, 'm365');
    await (await openVault(t.deps, t.sctx, M365)).get(FOLDERS);
    await putLink(t, fake, { account: 'work2' });
    await (await openVault(t.deps, t.sctx, { account: 'work2', kind: 'm365', address: M365_ADDRESS })).get(FOLDERS);
    expect(fake.tokens.m365.refreshes).toBe(2);
    await (await openVault(t.deps, t.sctx, M365)).get(FOLDERS);   // m365's own token is still cached
    expect(fake.tokens.m365.refreshes).toBe(2);
  });

  it('forgetAccessTokens drops every cached token', async () => {
    const { t, fake } = setup();
    await linkDirect(t.env, t.state, fake, 'm365');
    await (await openVault(t.deps, t.sctx, M365)).get(FOLDERS);
    forgetAccessTokens();
    await (await openVault(t.deps, t.sctx, M365)).get(FOLDERS);
    expect(fake.tokens.m365.refreshes).toBe(2);
  });
});

describe('fail closed before the token is used', () => {
  const refusals: [string, Parameters<typeof putLink>[2]][] = [
    ['another provider', { provider: 'google' }],
    ['another address', { address: 'someone-else@work.example' }],
    ['a write scope', { scopes: [...READ_SCOPES, 'https://graph.microsoft.com/Mail.Send'] }],
    ['Mail.ReadWrite', { scopes: ['Mail.ReadWrite'] }],
    ['another provider\'s scope', { scopes: ['https://www.googleapis.com/auth/gmail.readonly'] }],
  ];
  for (const [what, o] of refusals) {
    it(`a stored link with ${what}: disabled{relink_required}, no provider request`, async () => {
      const { t, fake } = setup();
      await putLink(t, fake, o);
      const e = await failure(openVault(t.deps, t.sctx, M365));
      expect([e.code, e.detail.reason]).toEqual(['disabled', 'relink_required']);
      expect(e.detail.hint).toMatch(/link the Microsoft 365 account again/);
      expect(fake.requests).toEqual([]);
      expect(t.egressCalls).toEqual([]);
      expect(t.state.callCount('linkRotate')).toBe(0);
    });
  }

  it('a Gmail link with a scope beyond gmail.readonly is refused', async () => {
    const { t, fake } = setup();
    const sealed = await sealToken(t.env, { account: 'gmail', provider: 'google', address: GMAIL_ADDRESS }, fake.tokens.gmail.refresh);
    await t.state.linkPut('gmail', 'google', GMAIL_ADDRESS, sealed, ['https://www.googleapis.com/auth/gmail.modify']);
    expect((await failure(openVault(t.deps, t.sctx, GMAIL))).detail.reason).toBe('relink_required');
    expect(fake.requests).toEqual([]);
  });

  it('the control case: the same row with the right provider, address and scopes is used', async () => {
    const { t, fake } = setup();
    await putLink(t, fake);
    await (await openVault(t.deps, t.sctx, M365)).get(FOLDERS);
    expect(fake.tokens.m365.refreshes).toBe(1);
  });

  it('a token sealed for another binding: relink_required, logged as unseal_failed, nothing sent', async () => {
    const { t, fake } = setup();
    const sealed = await sealToken(t.env, { account: 'work2', provider: 'microsoft', address: M365_ADDRESS }, fake.tokens.m365.refresh);
    await t.state.linkPut('m365', 'microsoft', M365_ADDRESS, sealed, READ_SCOPES);
    const api = await openVault(t.deps, t.sctx, M365);
    expect((await failure(api.get(FOLDERS))).detail.reason).toBe('relink_required');
    expect(t.logs.join('\n')).toContain('unseal_failed');
    expect(fake.requests).toEqual([]);
  });

  it('not linked: disabled{account_not_linked}; unconfigured: disabled; state failure: internal{state_unavailable}', async () => {
    const { t } = setup();
    expect((await failure(openVault(t.deps, t.sctx, M365))).detail.reason).toBe('account_not_linked');
    expect(() => linkedAccountFor(createTestDeps().cfg, 'm365')).toThrow(BridgeError);
    expect(linkedAccountFor(t.cfg, 'gmail')).toEqual(GMAIL);
    t.state.failNext('linkGet');
    const e = await failure(openVault(t.deps, t.sctx, M365));
    expect([e.code, e.detail.reason]).toEqual(['internal', 'state_unavailable']);
  });

  it('storedScopesAllowed: within the read-only allowlist only, normalized, never empty', () => {
    expect(storedScopesAllowed('m365', READ_SCOPES)).toBe(true);
    expect(storedScopesAllowed('m365', ['offline_access', 'MAIL.READ', '00000003-0000-0000-c000-000000000000/User.Read'])).toBe(true);
    expect(storedScopesAllowed('m365', [])).toBe(false);
    expect(storedScopesAllowed('m365', 'Mail.Read')).toBe(false);
    expect(storedScopesAllowed('m365', ['Mail.Read', 'Mail.Send'])).toBe(false);
    expect(storedScopesAllowed('m365', ['Mail.Read', ''])).toBe(false);
    expect(storedScopesAllowed('gmail', ['https://www.googleapis.com/auth/gmail.readonly'])).toBe(true);
    expect(storedScopesAllowed('gmail', ['https://www.googleapis.com/auth/gmail.send'])).toBe(false);
    expect(storedScopesAllowed('gmail', ['mail.read'])).toBe(false);
  });
});
