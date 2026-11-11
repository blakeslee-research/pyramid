// withRetry (DESIGN §5.1, §9.5): attempt budget, full-jitter bounds, afterMs, classification, and the deadline.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { withRetry, type RetryDecision } from '../../../src/core/retry';

afterEach(() => {
  vi.restoreAllMocks();
});

const always = (): RetryDecision => ({ retry: true });
const never = (): RetryDecision => ({ retry: false });
const far = (): number => Date.now() + 60_000;

/** Records the delays withRetry asks setTimeout for, running them immediately. */
function captureDelays(): number[] {
  const delays: number[] = [];
  const real = globalThis.setTimeout;
  vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: () => void, ms?: number) => {
    delays.push(ms ?? 0);
    return real(fn, 0);
  }) as typeof setTimeout);
  return delays;
}

describe('withRetry', () => {
  it('returns the first success, passing the attempt number', async () => {
    const seen: number[] = [];
    const v = await withRetry(async (a) => { seen.push(a); if (a < 2) throw new Error('x'); return 'ok'; }, { attempts: 5, baseMs: 0, maxMs: 0 }, always, far());
    expect(v).toBe('ok');
    expect(seen).toEqual([0, 1, 2]);
  });

  it('makes exactly `attempts` attempts, then rethrows the last error (same object)', async () => {
    const errs = [new Error('e0'), new Error('e1'), new Error('e2')];
    let n = 0;
    const p = withRetry(async () => { throw errs[n++]; }, { attempts: 3, baseMs: 0, maxMs: 0 }, always, far());
    await expect(p).rejects.toBe(errs[2]);
    expect(n).toBe(3);
  });

  it('does not retry when classify says no, or when classify throws', async () => {
    let n = 0;
    const e = new Error('fatal');
    await expect(withRetry(async () => { n++; throw e; }, { attempts: 5, baseMs: 0, maxMs: 0 }, never, far())).rejects.toBe(e);
    expect(n).toBe(1);
    n = 0;
    await expect(withRetry(async () => { n++; throw e; }, { attempts: 5, baseMs: 0, maxMs: 0 }, () => { throw new Error('classify bug'); }, far())).rejects.toBe(e);
    expect(n).toBe(1);
  });

  it('uses full jitter: a uniform delay in [0, min(maxMs, baseMs × 2^attempt)]', async () => {
    const delays = captureDelays();
    vi.spyOn(Math, 'random').mockReturnValue(0.999999);
    await expect(withRetry(async () => { throw new Error('x'); }, { attempts: 6, baseMs: 300, maxMs: 2_000 }, always, far())).rejects.toThrow();
    expect(delays.map((d) => Math.round(d))).toEqual([300, 600, 1200, 2000, 2000]);
  });

  it('jitter can be zero', async () => {
    const delays = captureDelays();
    vi.spyOn(Math, 'random').mockReturnValue(0);
    await expect(withRetry(async () => { throw new Error('x'); }, { attempts: 3, baseMs: 250, maxMs: 2_000 }, always, far())).rejects.toThrow();
    expect(delays).toEqual([0, 0]);
  });

  it('every jittered delay is within bounds over many draws', async () => {
    const delays = captureDelays();
    await expect(withRetry(async () => { throw new Error('x'); }, { attempts: 200, baseMs: 10, maxMs: 50 }, always, far())).rejects.toThrow();
    expect(delays).toHaveLength(199);
    delays.forEach((d, i) => {
      expect(d).toBeGreaterThanOrEqual(0);
      expect(d).toBeLessThanOrEqual(Math.min(50, 10 * 2 ** i));
    });
  });

  it('honours afterMs (clamped at 0) instead of jitter', async () => {
    const delays = captureDelays();
    let n = 0;
    await withRetry(async () => { if (n++ < 2) throw new Error('x'); return 1; }, { attempts: 5, baseMs: 1000, maxMs: 1000 },
      () => ({ retry: true, afterMs: n === 1 ? 1234 : -50 }), far());
    expect(delays).toEqual([1234, 0]);
  });

  it('ignores a non-finite afterMs and falls back to jitter', async () => {
    const delays = captureDelays();
    vi.spyOn(Math, 'random').mockReturnValue(0.5);
    await expect(withRetry(async () => { throw new Error('x'); }, { attempts: 2, baseMs: 100, maxMs: 100 }, () => ({ retry: true, afterMs: Number.NaN }), far())).rejects.toThrow();
    expect(delays).toEqual([50]);
  });

  it('never sleeps past the deadline: stops and rethrows when the next attempt could not start in time', async () => {
    const delays = captureDelays();
    let n = 0;
    const e = new Error('x');
    await expect(withRetry(async () => { n++; throw e; }, { attempts: 10, baseMs: 0, maxMs: 0 }, () => ({ retry: true, afterMs: 5_000 }), Date.now() + 1_000)).rejects.toBe(e);
    expect(n).toBe(1);
    expect(delays).toEqual([]);
  });

  it('a deadline already in the past still runs the first attempt but never retries', async () => {
    let n = 0;
    await expect(withRetry(async () => { n++; throw new Error('x'); }, { attempts: 4, baseMs: 0, maxMs: 0 }, always, Date.now() - 1)).rejects.toThrow();
    expect(n).toBe(1);
  });

  it.each([0, -3, 0.5, Number.NaN, Number.POSITIVE_INFINITY, undefined])('treats attempts=%s as a bounded budget (at least one attempt, never unbounded)', async (attempts) => {
    let n = 0;
    await expect(withRetry(async () => { n++; throw new Error('x'); }, { attempts: attempts as number, baseMs: 0, maxMs: 0 }, always, Date.now() + 500)).rejects.toThrow();
    expect(n).toBeGreaterThanOrEqual(1);
    expect(n).toBeLessThanOrEqual(attempts === Number.POSITIVE_INFINITY ? 10_000 : 1);
  });

  it('really waits between attempts (timer-based)', async () => {
    const t0 = Date.now();
    let n = 0;
    await withRetry(async () => { if (n++ === 0) throw new Error('x'); return 1; }, { attempts: 2, baseMs: 0, maxMs: 0 }, () => ({ retry: true, afterMs: 40 }), far());
    expect(Date.now() - t0).toBeGreaterThanOrEqual(35);
  });
});
