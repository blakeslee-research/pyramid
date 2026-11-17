// D4c-mail-1 (plan §2.9 item 4; owner decision 2026-11-13: OBSERVE FIRST): the once-per-isolate realm observation, on
// the LIVE path (every MCP request that lists a category tool builds a call state). D6b stage 1 moved it from
// createServices (src/services/registry.ts) to the tool layer (src/gateway/tools.ts observeRealmOnce), which runs it when
// a request's call state is first built, at the same moment createServices ran it. Each "call" below is what
// createServices did, in its order: the observation, then the service groups over the per-call view (`legacyServices`).
// Pinned here:
//  - a clean realm writes no line, on the first call and on every later call;
//  - a replaced captured built-in writes EXACTLY ONE closed-code line per isolate, however many calls follow, and only
//    the closed fields (cid, reason `realm_tampered`, the number of changed entries) — the line is checked as the real
//    logger writes it;
//  - the observation never throws: not when the logger throws, not when the check itself throws;
//  - the same services are built either way, and the observation reads nothing of `deps` (the reads of the first call,
//    which observes, equal the reads of a later call, which does not);
//  - buildServer is where it runs on the live path: the first request that lists a category tool observes, once.
// "Once per isolate" is module state, so each case imports a FRESH tool-layer module graph (vi.resetModules), which is
// what a new isolate evaluates. The fresh graph captures its intrinsics at import (a pristine realm), and only then does
// a case replace a built-in; every replaced global is restored in a `finally`.
import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';
import { env as runtimeEnv } from 'cloudflare:workers';
import { makeDeps } from '../../../src/app';
import { parseConfig } from '../../../src/core/config';
import type { AppDeps, ServiceContext } from '../../../src/core/context';
import type { Env } from '../../../src/core/env';
import { realmIntact } from '../../../src/core/intrinsics';
import type { Logger } from '../../../src/core/log';
import type { Services } from '../../../src/services/registry';
import { captureLogger, TEST_VARS, testScope, testServiceContext } from '../../fakes/test-deps';

const INTRINSICS_PATH = '../../../src/core/intrinsics';
type CreateServices = (deps: AppDeps, sctx: ServiceContext) => Services;

function appDeps(): AppDeps {
  const { OAUTH_KV, STATE, RL_MCP, RL_AUTH } = runtimeEnv as Env;
  const env = { OAUTH_KV, STATE, RL_MCP, RL_AUTH, ...TEST_VARS } as Env;
  return makeDeps(env, parseConfig(env), captureLogger().log);
}

/** What createServices did, over a tool-layer module graph: the observation, then every group over the per-call view. */
function callOf(m: typeof import('../../../src/gateway/tools')): CreateServices {
  return (deps, sctx) => {
    m.observeRealmOnce(sctx.log, sctx.correlationId);
    return m.legacyServices({ deps, scope: testScope({ correlationId: sctx.correlationId }), nonce: 'realm-obs' }, { sctx });
  };
}

/** The "call" of a fresh module graph: a new isolate's view of the tool layer and its intrinsics. */
async function freshCreateServices(): Promise<CreateServices> {
  vi.resetModules();
  return callOf(await import('../../../src/gateway/tools'));
}

/** Which groups exist (the services themselves are fresh objects per call). */
const groups = (s: Services): Record<keyof Services, boolean> => ({
  mail: s.mail !== null, calendar: s.calendar !== null, contacts: s.contacts !== null, m365: s.m365 !== null, gmail: s.gmail !== null,
});

/** Runs `body` with Number.isSafeInteger replaced (a captured entry nothing on this path calls), restoring it after. */
async function withReplacedBuiltIn<T>(body: () => Promise<T> | T): Promise<T> {
  const original = Number.isSafeInteger;
  Number.isSafeInteger = (() => true) as typeof Number.isSafeInteger;
  try {
    return await body();
  } finally {
    Number.isSafeInteger = original;
  }
}

const tamperLines = (lines: readonly string[]): string[] => lines.filter((l) => l.includes('realm_tampered'));

afterEach(() => {
  vi.doUnmock(INTRINSICS_PATH);
  vi.resetModules();
});
afterAll(() => expect(realmIntact()).toEqual({ intact: true }));

describe('the tool layer: the once-per-isolate realm observation', () => {
  it('a clean realm: no line on the first call or on any later call; the services are built as before', async () => {
    const createServices = await freshCreateServices();
    const cap = captureLogger();
    const deps = appDeps();
    const built: Record<keyof Services, boolean>[] = [];
    for (let i = 0; i < 4; i++) built.push(groups(createServices(deps, testServiceContext(cap.log))));
    expect(tamperLines(cap.lines)).toEqual([]);
    expect(cap.lines).toEqual([]);
    for (const g of built) expect(g).toEqual({ mail: true, calendar: true, contacts: true, m365: false, gmail: false });
  });

  it('a replaced built-in: exactly ONE line for the isolate however many calls, in exactly the real logger\'s closed shape', async () => {
    const createServices = await freshCreateServices();
    const cap = captureLogger();
    const deps = appDeps();
    const built = await withReplacedBuiltIn(() => {
      const out: Record<keyof Services, boolean>[] = [];
      for (let i = 0; i < 6; i++) out.push(groups(createServices(deps, testServiceContext(cap.log, 120_000, `cid-realm-${i}`))));
      return out;
    });
    expect(cap.lines).toEqual(['{"level":"error","event":"internal_error","cid":"cid-realm-0","reason":"realm_tampered","count":1}']);
    // Nothing is refused: every call built the same services as on a clean realm.
    for (const g of built) expect(g).toEqual({ mail: true, calendar: true, contacts: true, m365: false, gmail: false });
  });

  it('the count is the number of changed entries (never their names or any value)', async () => {
    const createServices = await freshCreateServices();
    const cap = captureLogger();
    const originalParse = JSON.parse;
    const originalDecode = decodeURIComponent;
    await withReplacedBuiltIn(() => {
      JSON.parse = ((s: string) => originalParse(s)) as typeof JSON.parse;
      globalThis.decodeURIComponent = ((s: string) => originalDecode(s)) as typeof decodeURIComponent;
      try {
        createServices(appDeps(), testServiceContext(cap.log));
      } finally {
        JSON.parse = originalParse;
        globalThis.decodeURIComponent = originalDecode;
      }
    });
    expect(cap.records()).toEqual([{ level: 'error', event: 'internal_error', cid: 'cid-test-0001', reason: 'realm_tampered', count: 3 }]);
    expect(cap.lines.join('\n')).not.toMatch(/isSafeInteger|JSON|decodeURIComponent/);
  });

  it('once per isolate means the FIRST call: a realm clean then and replaced later is not reported here (the factory check covers later)', async () => {
    const createServices = await freshCreateServices();
    const cap = captureLogger();
    createServices(appDeps(), testServiceContext(cap.log));
    await withReplacedBuiltIn(() => { createServices(appDeps(), testServiceContext(cap.log)); });
    expect(cap.lines).toEqual([]);
  });

  it('never throws when the logger throws, and still returns the same services', async () => {
    const createServices = await freshCreateServices();
    let threw = 0;
    const throwing: Logger = {
      info: () => undefined,
      warn: () => undefined,
      error: (_e, f) => { if (f?.reason === 'realm_tampered') { threw++; throw new Error('sink down'); } },
    };
    const s = await withReplacedBuiltIn(() => createServices(appDeps(), testServiceContext(throwing)));
    expect(threw).toBe(1);
    expect(groups(s)).toEqual({ mail: true, calendar: true, contacts: true, m365: false, gmail: false });
    // And only once: a later call does not try again.
    await withReplacedBuiltIn(() => { createServices(appDeps(), testServiceContext(throwing)); });
    expect(threw).toBe(1);
  });

  it('never throws when the check itself throws (no line), and still returns the same services', async () => {
    vi.resetModules();
    let checks = 0;
    vi.doMock(INTRINSICS_PATH, async (importOriginal) => ({
      ...(await importOriginal<typeof import('../../../src/core/intrinsics')>()),
      realmIntact: () => { checks++; throw new Error('check failed'); },
    }));
    const createServices = callOf(await import('../../../src/gateway/tools'));
    const cap = captureLogger();
    const first = createServices(appDeps(), testServiceContext(cap.log));
    const second = createServices(appDeps(), testServiceContext(cap.log));
    expect(checks).toBe(1);
    expect(cap.lines).toEqual([]);
    expect(groups(first)).toEqual({ mail: true, calendar: true, contacts: true, m365: false, gmail: false });
    expect(groups(second)).toEqual(groups(first));
  });

  it('reads nothing of deps: the first call (which observes) reads exactly what a later call (which does not) reads', async () => {
    const createServices = await freshCreateServices();
    const raw = appDeps();
    const reads: string[] = [];
    const deps = new Proxy(raw, { get: (t, p) => { reads.push(String(p)); return Reflect.get(t, p); } });
    const cap = captureLogger();
    const s1 = await withReplacedBuiltIn(() => createServices(deps, testServiceContext(cap.log)));
    const firstReads = reads.splice(0);
    const s2 = createServices(deps, testServiceContext(cap.log));
    expect(firstReads).toEqual(reads);
    expect(firstReads.length).toBeGreaterThan(0);
    expect(groups(s1)).toEqual(groups(s2));
    expect(tamperLines(cap.lines)).toHaveLength(1);
  });

  it('on the live path it runs in buildServer: the first request that lists a category tool observes, once per isolate', async () => {
    vi.resetModules();
    const { buildServer } = await import('../../../src/mcp/server');
    const cap = captureLogger();
    const deps = { ...appDeps(), log: cap.log };
    await withReplacedBuiltIn(() => {
      for (let i = 0; i < 3; i++) buildServer({ deps, scope: testScope({ correlationId: `cid-build-${i}` }), nonce: 'realm-obs' });
    });
    expect(cap.lines).toEqual(['{"level":"error","event":"internal_error","cid":"cid-build-0","reason":"realm_tampered","count":1}']);
  });
});
