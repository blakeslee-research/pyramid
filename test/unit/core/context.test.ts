// Request scope and service context (DESIGN §6.1, §5.1).
import { describe, expect, it } from 'vitest';
import { createRequestScope, makeServiceContext, newCorrelationId } from '../../../src/core/context';
import { LIMITS } from '../../../src/core/limits';
import { captureLogger, testScope } from '../../fakes/test-deps';

describe('newCorrelationId', () => {
  it('is 12 random base64url chars', () => {
    const ids = new Set<string>();
    for (let i = 0; i < 1000; i++) {
      const id = newCorrelationId();
      expect(id).toMatch(/^[A-Za-z0-9_-]{12}$/);
      ids.add(id);
    }
    expect(ids.size).toBe(1000);
  });
});

describe('createRequestScope', () => {
  it('takes clientIp from CF-Connecting-IP (trimmed) and nothing else', () => {
    const s = createRequestScope(new Request('https://bridge.test/mcp', { headers: { 'CF-Connecting-IP': ' 160.79.104.10 ', 'X-Forwarded-For': '1.2.3.4' } }), 1234);
    expect(s.clientIp).toBe('160.79.104.10');
    expect(s.startedAt).toBe(1234);
    expect(s.correlationId).toMatch(/^[A-Za-z0-9_-]{12}$/);
    expect(s.control).toBeUndefined();
  });

  it('is null when the header is missing or blank; X-Forwarded-For / X-Real-IP are ignored', () => {
    expect(createRequestScope(new Request('https://bridge.test/', { headers: { 'X-Forwarded-For': '160.79.104.10', 'X-Real-IP': '160.79.104.10' } })).clientIp).toBeNull();
    expect(createRequestScope(new Request('https://bridge.test/', { headers: { 'CF-Connecting-IP': '   ' } })).clientIp).toBeNull();
  });

  it('gives every request its own correlation id', () => {
    const r = new Request('https://bridge.test/');
    expect(createRequestScope(r).correlationId).not.toBe(createRequestScope(r).correlationId);
  });

  it('defaults startedAt to now', () => {
    const before = Date.now();
    const s = createRequestScope(new Request('https://bridge.test/'));
    expect(s.startedAt).toBeGreaterThanOrEqual(before);
    expect(s.startedAt).toBeLessThanOrEqual(Date.now());
  });
});

describe('makeServiceContext', () => {
  const { log } = captureLogger();

  it('carries the correlation id and logger, with a deadline budgetMs from now and an abort signal', () => {
    const before = Date.now();
    const s = makeServiceContext(testScope({ correlationId: 'cid-x' }), log, 5_000);
    expect(s.correlationId).toBe('cid-x');
    expect(s.log).toBe(log);
    expect(s.deadlineAt).toBeGreaterThanOrEqual(before + 5_000);
    expect(s.deadlineAt).toBeLessThanOrEqual(Date.now() + 5_000);
    expect(s.signal.aborted).toBe(false);
  });

  it('defaults to the 120 s tool budget', () => {
    const s = makeServiceContext(testScope(), log);
    expect(LIMITS.toolBudgetMs).toBe(120_000);
    expect(s.deadlineAt - Date.now()).toBeGreaterThan(119_000);
    expect(s.deadlineAt - Date.now()).toBeLessThanOrEqual(120_000);
  });

  it.each([0, -1, Number.NaN, Infinity])('falls back to the default budget for %s', (b) => {
    const s = makeServiceContext(testScope(), log, b);
    expect(s.deadlineAt - Date.now()).toBeGreaterThan(119_000);
    expect(Number.isFinite(s.deadlineAt)).toBe(true);
  });

  it('aborts the signal when the budget elapses', async () => {
    const s = makeServiceContext(testScope(), log, 30);
    await new Promise<void>((resolve) => s.signal.addEventListener('abort', () => resolve()));
    expect(s.signal.aborted).toBe(true);
    expect(Date.now()).toBeGreaterThanOrEqual(s.deadlineAt - 5);
  });
});
