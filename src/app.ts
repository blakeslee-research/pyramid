// Composition root (DESIGN §2.2, §5.1). The only place that wires config, deps, the auth front and the MCP handler.
import { createAuthFront } from './auth/front';
import { runMaintenance } from './auth/maintenance';
import { getGatewayConfig } from './config/load';
import { getConfig, isBridgeDisabled, type Config } from './core/config';
import { createRequestScope, newCorrelationId, type AppDeps } from './core/context';
import { createEgress } from './core/egress';
import type { Env } from './core/env';
import { jsonResponse, withBaseHeaders } from './core/http';
import { createLogger, type Logger } from './core/log';
import { getState } from './core/state';
import { __setCallDepsForTest as setCallDeps, __setServicesSeamForTest } from './gateway/tools';
import { createMcpApiHandler } from './mcp/handler';
import { __setServicesOverride, type createServices } from './services/registry';

// ---------------------------------------------------------------------------------------------
// Test seams: no-ops unless `import.meta.env.MODE === 'test'` (set by Vite/Vitest; undefined in the wrangler bundle).

function isTestMode(): boolean {
  return (import.meta as { env?: { MODE?: string } }).env?.MODE === 'test';
}

let frontOverride: typeof createAuthFront | null = null;

/**
 * Replaces `createServices` everywhere (registry.createServices delegates to it, and the tool layer's legacyService
 * serves its groups). Test mode only. D6b stage 1 keeps it for the fake-services tool tests; it goes in stage 3.
 */
export function __setServicesFactoryForTest(f: typeof createServices | null): void {
  if (!isTestMode()) return;
  __setServicesOverride(f);
  __setServicesSeamForTest(f);
}

/**
 * Replaces the deps the tool layer's per-call view wraps (`f(deps)`, once per request; the real service groups, the
 * checked egress and the realm observation still run over the result). Test mode only.
 */
export function __setCallDepsForTest(f: ((d: AppDeps) => AppDeps) | null): void {
  if (!isTestMode()) return;
  setCallDeps(f);
}

/** Replaces `createAuthFront` in handleFetch. Test mode only. */
export function __setFrontFactoryForTest(f: typeof createAuthFront | null): void {
  if (!isTestMode()) return;
  frontOverride = f;
}

// ---------------------------------------------------------------------------------------------

const KILLABLE_PATHS: ReadonlySet<string> = new Set(['/mcp', '/token']);

function isKillablePath(pathname: string): boolean {
  return KILLABLE_PATHS.has(pathname) || pathname.startsWith('/mcp/');
}

function unavailable(cid: string): Response {
  const r = jsonResponse(503, { error: 'temporarily_unavailable' });
  r.headers.set('X-Correlation-Id', cid);
  return r;
}

export function makeDeps(env: Env, cfg: Config, log: Logger = createLogger()): AppDeps {
  return { env, cfg, log, state: getState(env), egress: createEgress(env, cfg), now: () => Date.now() };
}

/**
 * (1) BRIDGE_DISABLED → 503 for /mcp and /token; (2) config (hostname_invalid → 503; missing OAUTH_KV/STATE → 503);
 * (3) deps + RequestScope; (4) auth front → provider → MCP handler; (5) base headers + X-Correlation-Id.
 * Any exception → 500 {"error":"internal","correlationId":cid}.
 */
export async function handleFetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const log = createLogger();
  const startedAt = Date.now();
  let cid = newCorrelationId();
  let route = '/';
  let res: Response;
  try {
    route = new URL(req.url).pathname;
    // Fails closed: anything but absent, empty or "false" (trimmed, any case) is a hard kill (config.ts).
    if (isBridgeDisabled(env.BRIDGE_DISABLED) && isKillablePath(route)) {
      log.warn('kill_switch', { cid, route, reason: 'env' });
      res = unavailable(cid);
    } else {
      const cfg = getConfig(env);
      // P1 dark launch (GATEWAY-DESIGN §18): build and validate the gateway model; the result is not used yet. A
      // failure is logged by error class only and never affects the request.
      try {
        getGatewayConfig(env);
      } catch (e) {
        log.warn('config', { cid, reason: 'gateway_config_error', errName: e instanceof Error ? e.constructor.name : typeof e });
      }
      if (cfg.problems.includes('hostname_invalid') || !env.OAUTH_KV || !env.STATE) {
        log.error('config', { cid, reason: cfg.problems.includes('hostname_invalid') ? 'hostname_invalid' : 'binding_missing' });
        res = unavailable(cid);
      } else {
        const scope = createRequestScope(req, startedAt);
        cid = scope.correlationId;
        const deps = makeDeps(env, cfg, log);
        const front = (frontOverride ?? createAuthFront)(deps, createMcpApiHandler(deps, scope), scope);
        res = withBaseHeaders(await front.fetch(req, env, ctx));
      }
    }
  } catch (e) {
    log.error('internal_error', { cid, route, errName: e instanceof Error ? e.constructor.name : typeof e });
    res = jsonResponse(500, { error: 'internal', correlationId: cid });
  }
  res = withBaseHeaders(res);
  try {
    res.headers.set('X-Correlation-Id', cid);
  } catch {
    // withBaseHeaders returns mutable headers; this is defensive only.
  }
  log.info('request', { cid, route, method: req.method, status: res.status, durMs: Date.now() - startedAt });
  return res;
}

/** Daily cron → runMaintenance. Never throws. */
export async function handleScheduled(env: Env): Promise<void> {
  const log = createLogger();
  try {
    const cfg = getConfig(env);
    if (cfg.problems.includes('hostname_invalid') || !env.OAUTH_KV || !env.STATE) {
      log.error('config', { reason: 'maintenance_skipped' });
      return;
    }
    await runMaintenance(makeDeps(env, cfg, log));
  } catch (e) {
    log.error('internal_error', { route: 'scheduled', errName: e instanceof Error ? e.constructor.name : typeof e });
  }
}
