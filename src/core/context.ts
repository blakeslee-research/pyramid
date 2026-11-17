// Dependency and request context types (DESIGN §6.1).
import type { Config } from './config';
import { randomToken } from './crypto';
import type { Egress } from './egress';
import type { Env } from './env';
import { LIMITS } from './limits';
import type { Logger } from './log';
import type { BridgeStateApi, ControlState } from './state';

export interface AppDeps { env: Env; cfg: Config; log: Logger; state: BridgeStateApi; egress: Egress; now(): number }
/**
 * `grantId` (D6b): the OAuth grant of an authenticated /mcp request, set by the auth front (src/auth/front.ts) once the
 * token's grant passed its checks; null before that, and in tests without a front (cursor grant key `g:none`). Optional
 * in the type so scopes built before D6b (tests) stay valid: absent reads as null.
 */
export interface RequestScope { correlationId: string; startedAt: number; clientIp: string | null; control?: ControlState; grantId?: string | null }
export interface ServiceContext { correlationId: string; deadlineAt: number; signal: AbortSignal; log: Logger }

/** 12 random base64url chars. */
export function newCorrelationId(): string {
  return randomToken(9);
}

/** A fresh scope for one request; `clientIp` is `CF-Connecting-IP` (null when absent). */
export function createRequestScope(req: Request, now: number = Date.now()): RequestScope {
  const ip = req.headers.get('CF-Connecting-IP');
  return { correlationId: newCorrelationId(), startedAt: now, clientIp: ip === null || ip.trim() === '' ? null : ip.trim(), grantId: null };
}

/** Deadline and abort signal for one tool call, `budgetMs` from now. */
export function makeServiceContext(scope: RequestScope, log: Logger, budgetMs: number = LIMITS.toolBudgetMs): ServiceContext {
  const budget = Number.isFinite(budgetMs) && budgetMs > 0 ? budgetMs : LIMITS.toolBudgetMs;
  return {
    correlationId: scope.correlationId,
    deadlineAt: Date.now() + budget,
    signal: AbortSignal.timeout(budget),
    log,
  };
}
