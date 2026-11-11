// Retry with full-jitter exponential backoff (DESIGN §5.1, §9.5). Never retries past `deadlineAt`.

export type RetryDecision = { retry: false } | { retry: true; afterMs?: number };

/**
 * Runs `fn(attempt)` with attempt = 0, 1, … up to `policy.attempts` attempts in total.
 * After a failure that `classify` marks retryable, waits `afterMs` when given, else a uniformly random
 * delay in [0, min(maxMs, baseMs × 2^attempt)]. Stops and rethrows the last error when the next attempt
 * could not start before `deadlineAt` (epoch ms), when attempts are exhausted, or when the error is not retryable.
 */
export async function withRetry<T>(
  fn: (attempt: number) => Promise<T>,
  policy: { attempts: number; baseMs: number; maxMs: number },
  classify: (e: unknown) => RetryDecision,
  deadlineAt: number,
): Promise<T> {
  // A non-finite budget (NaN would make `attempt + 1 >= attempts` never true) means a single attempt.
  const attempts = Number.isFinite(policy.attempts) ? Math.max(1, Math.floor(policy.attempts)) : 1;
  for (let attempt = 0; ; attempt++) {
    try {
      return await fn(attempt);
    } catch (e) {
      if (attempt + 1 >= attempts) throw e;
      let decision: RetryDecision;
      try {
        decision = classify(e);
      } catch {
        throw e;
      }
      if (!decision.retry) throw e;
      const cap = Math.min(policy.maxMs, policy.baseMs * 2 ** attempt);
      const delay = decision.afterMs !== undefined && Number.isFinite(decision.afterMs)
        ? Math.max(0, decision.afterMs)
        : Math.random() * Math.max(0, cap);
      if (Date.now() + delay >= deadlineAt) throw e;
      await new Promise<void>((resolve) => setTimeout(resolve, delay));
    }
  }
}
