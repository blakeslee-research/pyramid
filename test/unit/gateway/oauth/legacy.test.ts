// SEC-112 behaviour (tag P8; the behaviour lands in P4b, plan §9 item 8): new code never reads the legacy
// `linked_accounts` table. An account with only a legacy row reads as NOT linked (fail closed, owner decision 24 met by
// ignoring the row): the vault answers account_not_linked, the new link read returns nothing, account_info and the
// owner page show it as not linked, and no legacy linked-account method is called by any of them.
import { afterEach, describe, expect, it } from 'vitest';
import { BridgeError } from '../../../../src/core/errors';
import { forgetAccessTokens, linkedAccountFor, openVault } from '../../../../src/gateway/oauth/access';
import { createGraphMailEntry as createGraphMailService } from '../../../../src/categories/mail/entry';
import { FakeLinked, LINKED_ENV, M365_ADDRESS, GMAIL_ADDRESS } from '../../../fakes/fake-linked';
import type { FakeState } from '../../../fakes/fake-state';
import { createTestDeps } from '../../../fakes/test-deps';
import { Browser, enrollOwner, harness as authHarness, login, newAuthenticator, ownerAction, ownerHtml } from '../../auth/helpers';
import { callTool, harness as mcpHarness, resetSeam, textOf } from '../../mcp/helpers';

const LEGACY_METHODS = ['linkedGet', 'linkedPut', 'linkedRotate', 'linkedDelete', 'linkedList'];
const SEALED = `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`;

afterEach(() => { forgetAccessTokens(); resetSeam(); });

/** Seeds legacy rows for both providers and returns the index of the first call made after the seeding. */
async function seedLegacy(state: FakeState): Promise<number> {
  await state.linkedPut('m365', M365_ADDRESS, SEALED);
  await state.linkedPut('gmail', GMAIL_ADDRESS, SEALED);
  return state.calls.length;
}

function legacyCallsSince(state: FakeState, from: number): string[] {
  return state.calls.slice(from).map((c) => String(c.method)).filter((m) => LEGACY_METHODS.includes(m));
}

describe('a legacy linked_accounts row is never read', () => {
  it('the vault: account_not_linked, the new link read returns nothing, nothing leaves the Worker', async () => {
    const fake = new FakeLinked();
    const t = createTestDeps({ env: { ...LINKED_ENV }, fetch: fake.fetch });
    const from = await seedLegacy(t.state);
    for (const p of ['m365', 'gmail'] as const) {
      const e = await openVault(t.deps, t.sctx, linkedAccountFor(t.cfg, p)).then(() => null, (x: unknown) => x);
      expect(e).toBeInstanceOf(BridgeError);
      expect([(e as BridgeError).code, (e as BridgeError).detail.reason]).toEqual(['disabled', 'account_not_linked']);
      expect(await t.state.linkGet(p)).toBeNull();
    }
    const svc = await createGraphMailService(t.deps, t.sctx).listFolders().then(() => null, (x: unknown) => x as BridgeError);
    expect(svc?.detail.reason).toBe('account_not_linked');
    expect(fake.requests).toEqual([]);
    expect(t.egressCalls).toEqual([]);
    expect(legacyCallsSince(t.state, from)).toEqual([]);
    expect(t.state.linked.size).toBe(2);   // untouched
  });

  it('account_info: linked false for both work accounts, no legacy method called', async () => {
    const h = mcpHarness({ env: { ...LINKED_ENV } });
    const from = await seedLegacy(h.state);
    const result = JSON.parse(textOf(await callTool(h, 'account_info', {}))).result;
    // D6b: account_info lists `accounts` (mailAccounts is gone); an unlinked work account's status is not_linked.
    expect(result.accounts.filter((a: { account: string }) => a.account !== 'icloud')).toMatchObject([
      { account: 'm365', address: M365_ADDRESS, status: 'not_linked' },
      { account: 'gmail', address: GMAIL_ADDRESS, status: 'not_linked' },
    ]);
    expect(h.state.callCount('linkList')).toBe(1);
    expect(legacyCallsSince(h.state, from)).toEqual([]);
  });

  it('the owner page: both accounts not linked, no Unlink offered; Unlink finds nothing and leaves the legacy row alone', async () => {
    const h = authHarness({ env: { ...LINKED_ENV } });
    const auth = newAuthenticator();
    expect((await enrollOwner(new Browser(h), auth)).status).toBe(200);
    const b = new Browser(h);
    expect((await login(b, auth)).status).toBe(200);
    const from = await seedLegacy(h.state);
    const html = await ownerHtml(b, '/owner/accounts');
    expect((html.match(/not linked/g) ?? []).length).toBe(2);
    expect(html).not.toContain('linked as');
    expect(html).not.toContain('value="linked-unlink"');
    expect((await ownerAction(b, 'linked-unlink', { provider: 'm365' })).headers.get('Location')).toMatch(/notice=unlink-none$/);
    expect(legacyCallsSince(h.state, from)).toEqual([]);
    expect(h.state.linked.size).toBe(2);
  });
});
