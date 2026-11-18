// The legacy `linked_accounts` table is never read (S2 keeps the rule): an account with only a legacy row reads as NOT
// signed in. The vault answers account_not_linked, revokeStoredLink finds nothing, nothing leaves the Worker, and no
// legacy linked-account method is called. (The account_info and owner-page halves of this rule moved with their code:
// test/unit/gateway/accounts.test.ts and test/unit/auth/owner.test.ts.)
import { afterEach, describe, expect, it } from 'vitest';
import { BridgeError } from '../../../../src/core/errors';
import { forgetAccessTokens, openRestVault, revokeStoredLink } from '../../../../src/gateway/oauth/access';
import type { FakeState } from '../../../fakes/fake-state';
import { G_ADDRESS, G_APP, linkedDeps, MS_ADDRESS, MS_APP, seedAppSecret } from './helpers';

const LEGACY_METHODS = ['linkedGet', 'linkedPut', 'linkedRotate', 'linkedDelete', 'linkedList'];
const SEALED = `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`;

afterEach(() => forgetAccessTokens());

/** Seeds legacy rows for both providers and returns the index of the first call made after the seeding. */
async function seedLegacy(state: FakeState): Promise<number> {
  await state.linkedPut('m365', MS_ADDRESS, SEALED);
  await state.linkedPut('gmail', G_ADDRESS, SEALED);
  return state.calls.length;
}

function legacyCallsSince(state: FakeState, from: number): string[] {
  return state.calls.slice(from).map((c) => String(c.method)).filter((m) => LEGACY_METHODS.includes(m));
}

describe('a legacy linked_accounts row is never read', () => {
  it('the vault: account_not_linked for the legacy account ids and for panel accounts; nothing leaves the Worker', async () => {
    const t = linkedDeps();
    await seedAppSecret(t.env, t.state, MS_APP);
    await seedAppSecret(t.env, t.state, G_APP);
    const from = await seedLegacy(t.state);
    for (const [account, app] of [['m365', MS_APP], ['gmail', G_APP], ['work-ms', MS_APP], ['work-g', G_APP]] as const) {
      for (const abilities of [{ write: false, send: false }, { write: true, send: true }]) {
        const e = await openRestVault(t.deps, t.sctx, { account, app }, abilities).then(() => null, (x: unknown) => x);
        expect(e).toBeInstanceOf(BridgeError);
        expect([(e as BridgeError).code, (e as BridgeError).detail.reason]).toEqual(['disabled', 'account_not_linked']);
      }
      expect(await t.state.linkGet(account)).toBeNull();
    }
    expect(await revokeStoredLink(t.deps, 'gmail', G_APP, [])).toBe('none');
    expect(t.providers.requests).toEqual([]);
    expect(t.egressCalls).toEqual([]);
    expect(legacyCallsSince(t.state, from)).toEqual([]);
    expect(t.state.linked.size).toBe(2);   // untouched
  });
});
