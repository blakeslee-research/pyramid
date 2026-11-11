// stateCall: the deploy-skew guard for Durable Object methods (GATEWAY-DESIGN §13.4, SEC-105). A Worker that calls a method
// the object's (older) code lacks gets internal{state_method_missing}, never a fallback; every other error passes unchanged.
import { env } from 'cloudflare:workers';
import { describe, expect, it, vi } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { stateCall, type BridgeStateApi } from '../../../src/core/state';

/** A method name no BridgeState version has, typed as an API method the way a newer Worker would call it. */
const MISSING = 'methodFromTheFuture' as 'getControl';

function realStub(): BridgeStateApi {
  return env.STATE.get(env.STATE.newUniqueId()) as unknown as BridgeStateApi;
}

async function rejection(p: Promise<unknown>): Promise<unknown> {
  return p.then(() => { throw new Error('expected a rejection'); }, (e: unknown) => e);
}

function expectMissing(e: unknown): void {
  expect(e).toBeInstanceOf(BridgeError);
  expect((e as BridgeError).code).toBe('internal');
  expect((e as BridgeError).detail).toEqual({ reason: 'state_method_missing' });
}

/** Every BridgeStateApi method as a spy (a plain object standing in for a stub). */
function spyApi(over: Record<string, unknown> = {}): Record<string, ReturnType<typeof vi.fn>> & BridgeStateApi {
  const names = ['getControl', 'setKillSwitch', 'checkCircuit', 'consumeQuota', 'storageStats', 'recordAudit', 'linkedList'];
  return Object.assign(Object.fromEntries(names.map((n) => [n, vi.fn(async () => `${n}-result`)])), over) as never;
}

describe('the runtime behaviour stateCall relies on (pinned, so a workerd change is noticed)', () => {
  it('a real RPC stub reports any name as a function and rejects the call with "does not implement"', async () => {
    const stub = realStub() as unknown as Record<string, () => Promise<unknown>>;
    expect(typeof stub[MISSING]).toBe('function');
    let e: unknown;
    try {
      await stub[MISSING]!();
    } catch (err) {
      e = err;
    }
    expect(e).toBeInstanceOf(TypeError);
    expect((e as Error).message).toBe(`The RPC receiver does not implement "${MISSING}".`);
  }, 30_000);   // the file's first Durable Object call pays the object's cold start
});

describe('stateCall (SEC-105)', () => {
  it('maps a missing method on a real Durable Object stub to internal{state_method_missing}, keeping the cause', async () => {
    const e = await rejection(stateCall(realStub(), MISSING));
    expectMissing(e);
    expect((e as Error).cause).toBeInstanceOf(TypeError);
    expect(((e as Error).cause as Error).message).toContain(`does not implement "${MISSING}"`);
  });

  it('maps a method absent from a plain object to the same error, without calling anything else (no fallback)', async () => {
    const api = spyApi();
    expectMissing(await rejection(stateCall(api, MISSING)));
    for (const fn of Object.values(api)) expect(fn).not.toHaveBeenCalled();
    // A non-function property is missing too.
    expectMissing(await rejection(stateCall(spyApi({ [MISSING]: 'not a method' }), MISSING)));
  });

  it('passes a present method’s result through, with its arguments and receiver', async () => {
    const s = realStub();
    expect(await stateCall(s, 'getControl')).toMatchObject({ killSwitch: false, hasCredentials: false });
    await stateCall(s, 'setKillSwitch', true);
    expect((await stateCall(s, 'getControl')).killSwitch).toBe(true);
    const api = spyApi();
    expect(await stateCall(api, 'checkCircuit', 'fp')).toBe('checkCircuit-result');
    expect(api.checkCircuit).toHaveBeenCalledWith('fp');
    expect(vi.mocked(api.checkCircuit).mock.contexts[0]).toBe(api);
    for (const [n, fn] of Object.entries(api)) if (n !== 'checkCircuit') expect(fn).not.toHaveBeenCalled();
  });

  it('rethrows every other error unchanged: never mapped, never a fallback', async () => {
    const boom = new Error('boom');
    const api = spyApi({ getControl: vi.fn(async () => { throw boom; }) });
    expect(await rejection(stateCall(api, 'getControl'))).toBe(boom);
    for (const [n, fn] of Object.entries(api)) if (n !== 'getControl') expect(fn).not.toHaveBeenCalled();
    // A synchronous throw, and a "does not implement" TypeError naming ANOTHER method, are rethrown as they are.
    const sync = new RangeError('sync');
    expect(await rejection(stateCall(spyApi({ getControl: () => { throw sync; } }), 'getControl'))).toBe(sync);
    const other = new TypeError('The RPC receiver does not implement "somethingElse".');
    expect(await rejection(stateCall(spyApi({ getControl: vi.fn(async () => { throw other; }) }), 'getControl'))).toBe(other);
    // A real object's argument violation stays a plain Error (not a BridgeError).
    const e = await rejection(stateCall(realStub(), 'setKillSwitch', 'yes' as unknown as boolean));
    expect(e).toBeInstanceOf(Error);
    expect(e).not.toBeInstanceOf(BridgeError);
    expect((e as Error).message).toMatch(/invalid argument on/);
  });
});
