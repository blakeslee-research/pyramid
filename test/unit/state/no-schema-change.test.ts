// D4c-mail-1 "realm" changes no schema and adds no Durable Object method (plan §3.2, "Commit / deploy D4c-mail-1": one-step
// rollback to D4c-0c needs both). The schema half is already pinned elsewhere and is not repeated here:
//  - test/unit/state/migration-compat.test.ts pins SCHEMA_VERSION === 6, MIGRATIONS.length === 6, and the sha256 of the six
//    shipped migration entries (v1 to v6), so no migration can be added or edited silently.
// What nothing pinned before this file: the Durable Object's METHOD LIST, the RPC surface the Worker and the rollback
// target call. A method added (or removed) here is a deploy-ordering decision (a new method needs the "missing storage
// method" handling of GATEWAY-DESIGN §6.4 and a rollback note); this pin makes it a visible diff.
//
// HOW THE LIST WAS DERIVED: from the committed tree at HEAD = e5e1791 (D4c-0c, the previous deploy step and this step's
// rollback target), by `git show HEAD:src/state/bridge-state.ts`, taking the method declarations of `export class
// BridgeState` (two-space-indented `name(` / `async name(` / `override async name(`: the last is `alarm`), constructor
// excluded; src/state/ was byte-identical to HEAD in that step. D6a (the step after D4c-contacts) adds exactly two methods,
// `cursorPut` and `cursorTake` (no caller yet, schema unchanged at v5); D6b adds `grantViewGet` and `grantViewPut`; S1a (Run 2,
// schema v6) adds ten (settings, secrets, accountPurge, linkScopesSet; no caller yet); S2 (Run 2, the Google and Microsoft sign-in and
// the settings panel) adds NO method and NO schema change: it only gives those ten their callers (src/settings/store.ts, src/auth/owner.ts,
// src/auth/link-account.ts, src/core/secrets.ts, src/gateway/oauth/access.ts), and its rollback target S1a (6ed6358) boots on the same
// store (test/e2e/rollback-rehearsal.sh). The runtime list below is the sum.
import { describe, expect, it } from 'vitest';
import { BridgeState, SCHEMA_VERSION } from '../../../src/state/bridge-state';

/** BridgeState's own prototype methods at D4c-0c (e5e1791) plus D6a's two (cursorPut, cursorTake: first caller D6b) and
 *  D6b's two (grantViewGet, grantViewPut: no caller yet, first caller D7a; schema unchanged at v5) and S1a's ten (schema v6, first
 *  callers S1b), sorted. */
const METHODS_AT_D4C_0C: readonly string[] = [
  'accountPurge', 'acquireLease', 'advanceGrantsNotBefore', 'alarm', 'armConnect', 'cacheDelete', 'cacheGet', 'cachePut', 'cardIndex2Apply', 'cardIndex2Get', 'cardIndexApply',
  'cardIndexGet', 'checkCircuit', 'checkCircuitFor', 'claimOnce', 'claimUse', 'clearFailures', 'consumeQuota', 'consumeQuotas', 'countQuota',
  'createSession', 'cursorPut', 'cursorTake', 'deleteCredential', 'deleteSession', 'disarmConnect', 'enrollCredential', 'getBackup', 'getChallengeKey', 'getControl',
  'getEnrollment', 'getMailRemoveDefault', 'getSession', 'grantViewGet', 'grantViewPut', 'healthFor', 'idemBegin', 'idemFinish', 'linkDelete', 'linkGet', 'linkList', 'linkPut',
  'linkRotate', 'linkScopesSet', 'linkedDelete', 'linkedGet', 'linkedList', 'linkedPut', 'linkedRotate', 'listAudit', 'listBackups', 'listCredentials',
  'lockoutStatus', 'noteAppleAuth', 'noteAuthFor', 'putBackup', 'putChallenge', 'recordAudit', 'recordFailure', 'releaseLease', 'releaseOnce',
  'resetCircuit', 'resetCircuitFor', 'secretDelete', 'secretGet', 'secretList', 'secretPut', 'setKillSwitch', 'setMailRemoveDefault', 'setOAuthClientId',
  'settingsApply', 'settingsGet', 'settingsHistory', 'settingsRevision', 'storageStats', 'takeChallenge',
  'takeConnectArmForGrant', 'updateCredentialUse',
];

const ownMethods = (proto: object): string[] =>
  Object.getOwnPropertyNames(proto).filter((k) => k !== 'constructor' && typeof Object.getOwnPropertyDescriptor(proto, k)?.value === 'function').sort();

describe('S1a added exactly ten methods and schema v6 to the Durable Object, and S2 changes neither (the schema itself is pinned in migration-compat.test.ts)', () => {
  it('BridgeState has exactly the methods it had at D4c-0c plus the D6a, D6b and S1a ones: S2 adds and removes none', () => {
    expect([...METHODS_AT_D4C_0C]).toEqual([...METHODS_AT_D4C_0C].sort());
    expect(ownMethods(BridgeState.prototype)).toEqual(METHODS_AT_D4C_0C);
  });

  it('the schema version is the S1a one (6) in S2 too (no schema change), as the S2 to S1a rollback rehearsal assumes', () => {
    expect(SCHEMA_VERSION).toBe(6);
  });

  it('the pin has teeth: a method added to or removed from a prototype changes the list', () => {
    class Probe extends (BridgeState as unknown as new (...a: never[]) => object) { extra(): number { return 1; } }
    expect(ownMethods(Probe.prototype)).toEqual(['extra']);
    const fake = Object.create(null) as Record<string, unknown>;
    for (const m of METHODS_AT_D4C_0C.slice(1)) fake[m] = (): void => undefined;
    expect(ownMethods(fake)).not.toEqual(METHODS_AT_D4C_0C);
    expect(METHODS_AT_D4C_0C.length).toBeGreaterThan(50);
  });
});
