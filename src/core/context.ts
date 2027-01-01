// Dependency and request context types (DESIGN §6.1).
import type { Config } from './config';
import { randomToken } from './crypto';
import type { Egress, WebEgress } from './egress';
import type { Env } from './env';
import { LIMITS } from './limits';
import type { Logger } from './log';
import type { FilterNotes, MailFilterRuntime } from '../gateway/mail-filter/types';
import type { BridgeStateApi, ControlState } from './state';

export interface AppDeps {
  env: Env; cfg: Config; log: Logger; state: BridgeStateApi; egress: Egress; now(): number;
  /**
   * The request's mail filter (src/gateway/mail-filter/), set by the /mcp handler for every request: null when the owner has
   * stored no `mailFilter` section (nothing is filtered), else what applies it. Absent on the deps of anything that never
   * reaches a mail connector (the auth front, maintenance) and in tests; a mail call that finds it absent outside test
   * mode is refused (src/gateway/mail-filter/enforce.ts mailConnectorFor), never served unfiltered.
   */
  mailFilter?: MailFilterRuntime | null;
  /**
   * What sends the owner's web tools (S4; createWebEgress), a member of its own so that no connector, category or `Egress`
   * decorator ever holds it. Used only by src/gateway/web-tools/run.ts. Absent: every web tool call is refused.
   */
  webEgress?: WebEgress;
}
/**
 * `grantId` (D6b): the OAuth grant of an authenticated /mcp request, set by the auth front (src/auth/front.ts) once the
 * token's grant passed its checks; null before that, and in tests without a front (cursor grant key `g:none`). Optional
 * in the type so scopes built before D6b (tests) stay valid: absent reads as null.
 */
export interface RequestScope { correlationId: string; startedAt: number; clientIp: string | null; control?: ControlState; grantId?: string | null;
  /** POST /token only: the answer of the address group's spent rate limit, kept until the token guard knows whose request it is. */
  tokenLimited?: Response }
export interface ServiceContext {
  correlationId: string; deadlineAt: number; signal: AbortSignal; log: Logger;
  /** What the mail filter tells the tool layer about this call: per account, how many messages it could not judge (they are
   *  left out, and the account's search source says so). Set only when the request has a mail filter. */
  notes?: FilterNotes;
}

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
