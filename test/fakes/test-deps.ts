// Test dependency container (DESIGN §10.1). Builds a real Config (parseConfig) from a test Env, a FakeState,
// a capturing logger, and a REAL egress (createEgress) whose final I/O calls are replaced by fakes — so the host pin,
// header allowlist and redirect re-validation always run. Runs in workerd (egress.ts imports cloudflare:sockets).
//
//   const t = createTestDeps({ dav: FakeDav.icloud() });            // DAV over the fake server
//   const t = createTestDeps({ connect: new ScriptedConnector([...]).connect, env: { CAP_MAIL_SEND: 'false' } });
//   t.deps (AppDeps) · t.state (FakeState) · t.sctx (ServiceContext) · t.scope (RequestScope) · t.logs (parsed lines)
import { parseConfig, type Config } from '../../src/core/config';
import type { AppDeps, RequestScope, ServiceContext } from '../../src/core/context';
import { createEgress, createWebEgress, type ConnectFn, type Egress } from '../../src/core/egress';
import type { Env } from '../../src/core/env';
import { createLogger, type Logger } from '../../src/core/log';
import type { BridgeStateApi } from '../../src/core/state';
import type { FakeDav } from './fake-dav';
import { FakeState } from './fake-state';

/** The canary password used by vitest.config.ts; it must never appear in any log line or tool output. */
export const TEST_PASSWORD = 'canary-pw-7Q2xZ-do-not-log';

/** A binding that throws on any use (tests that need KV or the DO namespace pass their own). */
function unusedBinding<T>(name: string): T {
  return new Proxy({}, {
    get: (_t, prop) => {
      if (prop === 'then') return undefined;
      throw new Error(`test-deps: binding ${name} is not available in this test (accessed .${String(prop)})`);
    },
  }) as T;
}

/** A RateLimit binding that always allows (or always refuses). */
export function fakeRateLimit(success = true): RateLimit {
  return { limit: async () => ({ success }) } as unknown as RateLimit;
}

/**
 * The test configuration: the vitest.config.ts bindings (all seven families on). Tests never rely on the values
 * shipped in wrangler.jsonc (those are REPLACE_ME placeholders and an empty allowlist); a test that reads the
 * workerd `env` (which the vitest plugin fills from wrangler.jsonc) spreads these over it.
 */
export const TEST_VARS: Readonly<Partial<Env>> = Object.freeze({
  PUBLIC_HOSTNAME: 'bridge.test', MAIL_ADDRESS: 'owner@icloud.com', DAV_USERNAME: 'owner@example.com',
  APPLE_APP_PASSWORD: TEST_PASSWORD, OUTBOUND_ALLOWLIST: 'owner@icloud.com,friend@example.org',
  CAP_MAIL_READ: 'true', CAP_MAIL_WRITE: 'true', CAP_MAIL_SEND: 'true', CAP_CALENDAR_READ: 'true',
  CAP_CALENDAR_WRITE: 'true', CAP_CONTACTS_READ: 'true', CAP_CONTACTS_WRITE: 'true',
});

/** TEST_VARS as a plain Env, plus allowing rate limiters (other vars absent: their parser defaults apply). */
export function testEnv(overrides: Partial<Env> = {}): Env {
  return {
    OAUTH_KV: unusedBinding<KVNamespace>('OAUTH_KV'),
    STATE: unusedBinding<Env['STATE']>('STATE'),
    RL_MCP: fakeRateLimit(), RL_AUTH: fakeRateLimit(),
    ...TEST_VARS,
    ...overrides,
  };
}

/** parseConfig(testEnv(overrides)). */
export function testConfig(overrides: Partial<Env> = {}): Config {
  return parseConfig(testEnv(overrides));
}

export interface CapturedLog { log: Logger; lines: string[]; records: () => Record<string, string | number>[] }

/** A real allowlisted logger writing into an array. */
export function captureLogger(): CapturedLog {
  const lines: string[] = [];
  return { log: createLogger((l) => lines.push(l)), lines, records: () => lines.map((l) => JSON.parse(l) as Record<string, string | number>) };
}

/** A fetch that fails the test if anything tries to reach the network. */
export const noNetworkFetch: typeof fetch = async (input) => {
  throw new Error(`test-deps: unexpected network fetch to ${input instanceof Request ? input.url : String(input)}`);
};
/** A connect that fails the test if anything opens a socket. */
export const noNetworkConnect: ConnectFn = (addr) => {
  throw new Error(`test-deps: unexpected socket to ${addr.hostname}:${addr.port}`);
};

export function testScope(over: Partial<RequestScope> = {}): RequestScope {
  return { correlationId: 'cid-test-0001', startedAt: Date.now(), clientIp: '160.79.104.10', ...over };
}

/**
 * A budget of this many ms or more gets a signal without a timer: AbortSignal.timeout leaves an uncancellable timer that
 * stays active for the whole budget, each kit world used to leave one of 120 s, and the Workers test runtime allows only
 * 10,000 active timers per file (the conformance file ran into it). No test waits a minute of real time for an abort;
 * a test that needs the signal to abort in real time uses a shorter budget, which keeps the real timer.
 */
const NO_TIMER_BUDGET_MS = 60_000;

export function testServiceContext(log: Logger, budgetMs = 120_000, correlationId = 'cid-test-0001'): ServiceContext {
  const signal = budgetMs >= NO_TIMER_BUDGET_MS ? new AbortController().signal : AbortSignal.timeout(budgetMs);
  return { correlationId, deadlineAt: Date.now() + budgetMs, signal, log };
}

export interface TestDepsOptions {
  env?: Partial<Env>;
  /** Defaults to a fresh FakeState (with `now`). */
  state?: FakeState;
  /** DAV traffic goes to this fake server (egress `impl.fetch = dav.fetch`). */
  dav?: FakeDav;
  /** Overrides the fetch impl (takes precedence over `dav`). */
  fetch?: typeof fetch;
  /** Socket impl for IMAP/SMTP (e.g. `new ScriptedConnector(scripts).connect`). */
  connect?: ConnectFn;
  /**
   * Web tool requests (S4) go to this fetch (`new FakeWeb().fetch`, test/fakes/fake-web.ts), behind the REAL createWebEgress; unset, a
   * request fails as any unexpected one. When set, env.STATE reaches `state` (unless `env` gives its own), so stored keys open.
   */
  web?: typeof fetch;
  now?: () => number;
  /** Service budget for `sctx` (default LIMITS.toolBudgetMs = 120 s). */
  budgetMs?: number;
}

export interface TestDeps {
  deps: AppDeps; env: Env; cfg: Config; state: FakeState; egress: Egress;
  log: Logger; logs: string[]; records: () => Record<string, string | number>[];
  scope: RequestScope; sctx: ServiceContext;
  /** Every egress call, in order (spy for "no egress" assertions). */
  egressCalls: { kind: 'tcp' | 'dav' | 'linked'; detail: string }[];
}

export function createTestDeps(o: TestDepsOptions = {}): TestDeps {
  const now = o.now ?? (() => Date.now());
  const fakeState = o.state ?? new FakeState({ now });
  const env = testEnv({
    ...(o.web !== undefined ? { STATE: { idFromName: () => ({}), get: () => fakeState } as unknown as Env['STATE'] } : {}), ...o.env,
  });
  const cfg = parseConfig(env);
  const state: BridgeStateApi = fakeState;
  const { log, lines, records } = captureLogger();
  const real = createEgress(env, cfg, {
    fetch: o.fetch ?? o.dav?.fetch ?? noNetworkFetch,
    connect: o.connect ?? noNetworkConnect,
  });
  const egressCalls: TestDeps['egressCalls'] = [];
  const egress: Egress = {
    openTcp: (service, timeoutMs, login) => { egressCalls.push({ kind: 'tcp', detail: service }); return real.openTcp(service, timeoutMs, login); },
    davFetch: (req) => { egressCalls.push({ kind: 'dav', detail: `${req.method} ${req.url}` }); return real.davFetch(req); },
    linkedFetch: (req) => { egressCalls.push({ kind: 'linked', detail: `${req.target} ${req.path}` }); return real.linkedFetch(req); },
  };
  const scope = testScope();
  const sctx = testServiceContext(log, o.budgetMs ?? 120_000, scope.correlationId);
  const webEgress = createWebEgress(env, cfg, { fetch: o.web ?? noNetworkFetch });
  const deps: AppDeps = { env, cfg, log, state, egress, webEgress, now };
  return { deps, env, cfg, state: fakeState, egress, log, logs: lines, records, scope, sctx, egressCalls };
}
