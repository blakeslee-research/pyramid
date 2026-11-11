// withIdempotency (DESIGN §6.12, SEC-38): at-most-once writes; ambiguous outcomes are never retried automatically.
import { describe, expect, it } from 'vitest';
import { sha256Hex } from '../../../src/core/crypto';
import { BridgeError, type ErrorCode } from '../../../src/core/errors';
import { withIdempotency } from '../../../src/core/idempotency';
import { canonicalJson } from '../../../src/core/ids';
import type { IdemBeginResult } from '../../../src/core/state';
import { FakeState } from '../../fakes/fake-state';

async function code(p: Promise<unknown>): Promise<ErrorCode | string> {
  try {
    await p;
  } catch (e) {
    return e instanceof BridgeError ? e.code : `non-bridge:${String(e)}`;
  }
  return 'resolved';
}

const KEY = 'key-12345678';

describe('withIdempotency', () => {
  it('without a key just runs and never touches state', async () => {
    const s = new FakeState();
    let n = 0;
    expect(await withIdempotency(s, undefined, 'mail_send', { a: 1 }, async () => ++n)).toBe(1);
    expect(await withIdempotency(s, undefined, 'mail_send', { a: 1 }, async () => ++n)).toBe(2);
    expect(s.calls).toEqual([]);
  });

  it('runs once and replays the stored result for the same key and input', async () => {
    const s = new FakeState();
    let n = 0;
    const run = async (): Promise<{ id: string; n: number }> => ({ id: 'm1.x', n: ++n });
    const first = await withIdempotency(s, KEY, 'mail_draft', { to: ['a@b.cd'], idempotencyKey: KEY }, run);
    const second = await withIdempotency(s, KEY, 'mail_draft', { idempotencyKey: KEY, to: ['a@b.cd'] }, run);
    expect(first).toEqual({ id: 'm1.x', n: 1 });
    expect(second).toEqual(first);
    expect(n).toBe(1);
  });

  it('fingerprints the canonical input without idempotencyKey (sha256 hex)', async () => {
    const s = new FakeState();
    await withIdempotency(s, KEY, 't', { b: 2, a: 1, idempotencyKey: KEY }, async () => 1);
    const begin = s.calls.find((c) => c.method === 'idemBegin')!;
    expect(begin.args).toEqual([KEY, 't', await sha256Hex(canonicalJson({ a: 1, b: 2 }))]);
  });

  it('the same key with a different input → invalid_input{field:idempotencyKey}, without running', async () => {
    const s = new FakeState();
    await withIdempotency(s, KEY, 't', { a: 1 }, async () => 1);
    let ran = false;
    let err: unknown;
    try {
      await withIdempotency(s, KEY, 't', { a: 2 }, async () => { ran = true; return 2; });
    } catch (e) { err = e; }
    expect(ran).toBe(false);
    expect(err).toBeInstanceOf(BridgeError);
    expect((err as BridgeError).code).toBe('invalid_input');
    expect((err as BridgeError).detail).toEqual({ field: 'idempotencyKey' });
  });

  it('a concurrent duplicate gets in_progress and does not run', async () => {
    const s = new FakeState();
    let release!: () => void;
    let runs = 0;
    const slow = withIdempotency(s, KEY, 't', { a: 1 }, async () => { runs++; await new Promise<void>((r) => { release = r; }); return 'done'; });
    await new Promise((r) => setTimeout(r, 0));
    expect(await code(withIdempotency(s, KEY, 't', { a: 1 }, async () => { runs++; return 'dup'; }))).toBe('in_progress');
    release();
    expect(await slow).toBe('done');
    expect(runs).toBe(1);
  });

  it('run throwing outcome_unknown marks the key unknown: every retry → outcome_unknown, never re-run', async () => {
    const s = new FakeState();
    let runs = 0;
    expect(await code(withIdempotency(s, KEY, 't', { a: 1 }, async () => { runs++; throw new BridgeError('outcome_unknown'); }))).toBe('outcome_unknown');
    expect(await code(withIdempotency(s, KEY, 't', { a: 1 }, async () => { runs++; return 1; }))).toBe('outcome_unknown');
    expect(runs).toBe(1);
    expect(s.calls.filter((c) => c.method === 'idemFinish').map((c) => c.args.slice(0, 2))).toEqual([[KEY, 'unknown']]);
  });

  it.each(['upstream_unavailable', 'gate_refused', 'conflict', 'internal'] as const)('run throwing %s deletes the record so a retry may run', async (c) => {
    const s = new FakeState();
    let runs = 0;
    expect(await code(withIdempotency(s, KEY, 't', { a: 1 }, async () => { runs++; throw new BridgeError(c); }))).toBe(c);
    expect(await withIdempotency(s, KEY, 't', { a: 1 }, async () => { runs++; return 'ok'; })).toBe('ok');
    expect(runs).toBe(2);
  });

  it('a non-BridgeError thrown by run is rethrown unchanged and the record deleted', async () => {
    const s = new FakeState();
    const e = new TypeError('boom');
    let got: unknown;
    try { await withIdempotency(s, KEY, 't', {}, async () => { throw e; }); } catch (x) { got = x; }
    expect(got).toBe(e);
    expect(s.calls.filter((c) => c.method === 'idemFinish').map((c) => c.args.slice(0, 2))).toEqual([[KEY, 'failed']]);
  });

  it('if the result cannot be stored, the key becomes unknown (a retry must not re-apply the write)', async () => {
    const s = new FakeState();
    let runs = 0;
    const big = 'x'.repeat(300_000); // > the 262,144-char resultJson limit
    expect(await withIdempotency(s, KEY, 't', { a: 1 }, async () => { runs++; return big; })).toBe(big);
    expect(await code(withIdempotency(s, KEY, 't', { a: 1 }, async () => { runs++; return 'again'; }))).toBe('outcome_unknown');
    expect(runs).toBe(1);
  });

  it('an idemFinish failure after an error does not mask the original error', async () => {
    const s = new FakeState();
    s.failNext('idemFinish', 1);
    expect(await code(withIdempotency(s, KEY, 't', {}, async () => { throw new BridgeError('conflict'); }))).toBe('conflict');
  });

  it('an idemBegin failure fails closed without running', async () => {
    const s = new FakeState();
    s.failNext('idemBegin', 1);
    let ran = false;
    expect(await code(withIdempotency(s, KEY, 't', {}, async () => { ran = true; return 1; }))).toMatch(/^non-bridge/);
    expect(ran).toBe(false);
  });

  it('an unexpected idemBegin state fails closed with internal, without running', async () => {
    const s = new FakeState();
    (s as unknown as { idemBegin: () => Promise<IdemBeginResult> }).idemBegin = async () => ({ state: 'weird' } as unknown as IdemBeginResult);
    let ran = false;
    expect(await code(withIdempotency(s, KEY, 't', {}, async () => { ran = true; return 1; }))).toBe('internal');
    expect(ran).toBe(false);
  });

  it('keys are scoped by tool: the same key for another tool is a mismatch, never a replay', async () => {
    const s = new FakeState();
    await withIdempotency(s, KEY, 'mail_draft', { a: 1 }, async () => 'draft');
    let ran = false;
    const r = await code(withIdempotency(s, KEY, 'mail_send', { a: 1 }, async () => { ran = true; return 'sent'; }));
    expect(r).toBe('invalid_input');
    expect(ran).toBe(false);
  });

  it('replays undefined results as null', async () => {
    const s = new FakeState();
    await withIdempotency(s, KEY, 't', {}, async () => undefined);
    expect(await withIdempotency(s, KEY, 't', {}, async () => 'x')).toBeNull();
  });
});
