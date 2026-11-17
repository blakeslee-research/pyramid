// D4c-mail-1 "realm" changes no schema and adds no Durable Object method (plan §3.2, "Commit / deploy D4c-mail-1": one-step
// rollback to D4c-0c needs both). The schema half is already pinned elsewhere and is not repeated here:
//  - test/unit/state/migration-compat.test.ts pins SCHEMA_VERSION === 5, MIGRATIONS.length === 5, and the sha256 of the five
//    shipped migration entries (v1 to v5), so no migration can be added or edited silently.
// What nothing pinned before this file: the Durable Object's METHOD LIST, the RPC surface the Worker and the rollback
// target call. A method added (or removed) here is a deploy-ordering decision (a new method needs the "missing storage
// method" handling of GATEWAY-DESIGN §6.4 and a rollback note); this pin makes it a visible diff.
//
// HOW THE LIST WAS DERIVED: from the committed tree at HEAD = e5e1791 (D4c-0c, the previous deploy step and this step's
// rollback target), by `git show HEAD:src/state/bridge-state.ts`, taking the method declarations of `export class
// BridgeState` (two-space-indented `name(` / `async name(` / `override async name(`: the last is `alarm`), constructor
// excluded; src/state/ was byte-identical to HEAD in that step. D6a (the step after D4c-contacts) adds exactly two methods,
// `cursorPut` and `cursorTake` (no caller yet, schema unchanged at v5); the runtime list below is the D4c-0c list plus those two.
import { describe, expect, it } from 'vitest';
import { BridgeState, SCHEMA_VERSION } from '../../../src/state/bridge-state';

/** BridgeState's own prototype methods at D4c-0c (e5e1791) plus D6a's two (cursorPut, cursorTake: first caller D6b) and
 *  D6b's two (grantViewGet, grantViewPut: no caller yet, first caller D7a; schema unchanged at v5), sorted. */
const METHODS_AT_D4C_0C: readonly string[] = [
  'acquireLease', 'advanceGrantsNotBefore', 'alarm', 'armConnect', 'cacheDelete', 'cacheGet', 'cachePut', 'cardIndex2Apply', 'cardIndex2Get', 'cardIndexApply',
  'cardIndexGet', 'checkCircuit', 'checkCircuitFor', 'claimOnce', 'claimUse', 'clearFailures', 'consumeQuota', 'consumeQuotas', 'countQuota',
  'createSession', 'cursorPut', 'cursorTake', 'deleteCredential', 'deleteSession', 'disarmConnect', 'enrollCredential', 'getBackup', 'getChallengeKey', 'getControl',
  'getEnrollment', 'getMailRemoveDefault', 'getSession', 'grantViewGet', 'grantViewPut', 'healthFor', 'idemBegin', 'idemFinish', 'linkDelete', 'linkGet', 'linkList', 'linkPut',
  'linkRotate', 'linkedDelete', 'linkedGet', 'linkedList', 'linkedPut', 'linkedRotate', 'listAudit', 'listBackups', 'listCredentials',
  'lockoutStatus', 'noteAppleAuth', 'noteAuthFor', 'putBackup', 'putChallenge', 'recordAudit', 'recordFailure', 'releaseLease', 'releaseOnce',
  'resetCircuit', 'resetCircuitFor', 'setKillSwitch', 'setMailRemoveDefault', 'setOAuthClientId', 'storageStats', 'takeChallenge',
  'takeConnectArmForGrant', 'updateCredentialUse',
];

const ownMethods = (proto: object): string[] =>
  Object.getOwnPropertyNames(proto).filter((k) => k !== 'constructor' && typeof Object.getOwnPropertyDescriptor(proto, k)?.value === 'function').sort();

describe('D6a adds only cursorPut and cursorTake to the Durable Object and no schema change (the schema itself is pinned in migration-compat.test.ts)', () => {
  it('BridgeState has exactly the methods it had at D4c-0c plus cursorPut and cursorTake', () => {
    expect([...METHODS_AT_D4C_0C]).toEqual([...METHODS_AT_D4C_0C].sort());
    expect(ownMethods(BridgeState.prototype)).toEqual(METHODS_AT_D4C_0C);
  });

  it('the schema version is still the D4c-0b one (5), as the rollback rehearsal pairing assumes', () => {
    expect(SCHEMA_VERSION).toBe(5);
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
