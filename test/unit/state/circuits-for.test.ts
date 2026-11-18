// Per-account circuit breakers and health (schema v4, GATEWAY-DESIGN §13.1, §14): today's breaker rule per account; the
// legacy alias `icloud` reads and writes exactly today's breaker in the `control` row (its `circuits` row holds health
// only); health records the last success and the last authentication error (a code, never upstream text).
import { describe, expect, it } from 'vitest';
import type { BridgeStateApi, CircuitState } from '../../../src/core/state';
import { count, describeBoth, expectInvalid, makeFake, makeReal, MIN, sql } from './helpers';

const CLOSED: CircuitState = { open: false, consecutiveFailures: 0, openedAt: null };
const LONG_ACCOUNT = `a${'b'.repeat(30)}`;

async function fails(state: BridgeStateApi, account: string, fp: string, n: number): Promise<CircuitState> {
  let last = CLOSED;
  for (let i = 0; i < n; i++) last = await state.noteAuthFor(account, 'failed', fp);
  return last;
}

describeBoth('per-account circuits (schema v4)', (make) => {
  it('an account with no row is closed, and checking it writes nothing', async () => {
    const { state } = await make();
    expect(await state.checkCircuitFor('m365', 'fp')).toEqual(CLOSED);
    expect(await state.healthFor(['m365'])).toEqual([{ account: 'm365', circuit: CLOSED, lastOkAt: null, lastErrorCode: null, lastErrorAt: null }]);
    await state.resetCircuitFor('m365');
    expect(await state.healthFor(['m365'])).toEqual([{ account: 'm365', circuit: CLOSED, lastOkAt: null, lastErrorCode: null, lastErrorAt: null }]);
  });

  it("follows today's breaker rule: three consecutive failures open it; an ok closes it; a new fingerprint restarts the count", async () => {
    const { state, clock } = await make();
    expect(await state.noteAuthFor('m365', 'failed', 'fp-1')).toEqual({ open: false, consecutiveFailures: 1, openedAt: null });
    expect(await state.noteAuthFor('m365', 'failed', 'fp-1')).toEqual({ open: false, consecutiveFailures: 2, openedAt: null });
    const opened = clock.now();
    expect(await state.noteAuthFor('m365', 'failed', 'fp-1')).toEqual({ open: true, consecutiveFailures: 3, openedAt: opened });
    clock.advance(MIN);
    expect(await state.noteAuthFor('m365', 'failed', 'fp-1')).toEqual({ open: true, consecutiveFailures: 4, openedAt: opened });
    expect(await state.checkCircuitFor('m365', 'fp-1')).toEqual({ open: true, consecutiveFailures: 4, openedAt: opened });
    expect(await state.noteAuthFor('m365', 'ok', 'fp-1')).toEqual(CLOSED);
    await fails(state, 'm365', 'fp-a', 2);
    expect(await state.noteAuthFor('m365', 'failed', 'fp-b')).toEqual({ open: false, consecutiveFailures: 1, openedAt: null });
  });

  it('checkCircuitFor keeps an open breaker for the same fingerprint and resets it for a new one', async () => {
    const { state, clock } = await make();
    await fails(state, 'gmail', 'fp-old', 3);
    expect(await state.checkCircuitFor('gmail', 'fp-old')).toEqual({ open: true, consecutiveFailures: 3, openedAt: clock.now() });
    expect(await state.checkCircuitFor('gmail', 'fp-new')).toEqual(CLOSED);
    expect((await state.healthFor(['gmail']))[0]!.circuit).toEqual(CLOSED);
    // The new fingerprint is now the stored one: three failures with it open the breaker again.
    await fails(state, 'gmail', 'fp-new', 2);
    expect(await state.checkCircuitFor('gmail', 'fp-new')).toMatchObject({ open: false, consecutiveFailures: 2 });
    expect((await state.noteAuthFor('gmail', 'failed', 'fp-new')).open).toBe(true);
  });

  it('checkCircuitFor on a closed breaker changes nothing', async () => {
    const { state } = await make();
    await state.noteAuthFor('m365', 'failed', 'fp');
    expect(await state.checkCircuitFor('m365', 'other')).toEqual({ open: false, consecutiveFailures: 1, openedAt: null });
    expect((await state.noteAuthFor('m365', 'failed', 'fp')).consecutiveFailures).toBe(2);
  });

  it('resetCircuitFor closes it and keeps the fingerprint and health', async () => {
    const { state, clock } = await make();
    const t = clock.now();
    await fails(state, 'm365', 'fp', 3);
    await state.resetCircuitFor('m365');
    expect(await state.healthFor(['m365'])).toEqual([{ account: 'm365', circuit: CLOSED, lastOkAt: null, lastErrorCode: 'upstream_auth_failed', lastErrorAt: t }]);
    // The fingerprint was kept: the next failure with it continues from zero, not from a fingerprint change.
    expect(await state.noteAuthFor('m365', 'failed', 'fp')).toEqual({ open: false, consecutiveFailures: 1, openedAt: null });
    expect(await state.checkCircuitFor('m365', 'fp')).toMatchObject({ consecutiveFailures: 1 });
  });

  it('records health: ok sets lastOkAt, failed sets the error code and time, each keeping the other', async () => {
    const { state, clock } = await make();
    const t0 = clock.now();
    await state.noteAuthFor('m365', 'ok', 'fp');
    expect(await state.healthFor(['m365'])).toEqual([{ account: 'm365', circuit: CLOSED, lastOkAt: t0, lastErrorCode: null, lastErrorAt: null }]);
    clock.advance(1000);
    await state.noteAuthFor('m365', 'failed', 'fp');
    expect((await state.healthFor(['m365']))[0]).toMatchObject({ lastOkAt: t0, lastErrorCode: 'upstream_auth_failed', lastErrorAt: t0 + 1000 });
    clock.advance(1000);
    await state.noteAuthFor('m365', 'ok', 'fp');
    expect((await state.healthFor(['m365']))[0]).toMatchObject({ lastOkAt: t0 + 2000, lastErrorCode: 'upstream_auth_failed', lastErrorAt: t0 + 1000 });
  });

  it("app_rejected (S2 fix pass) records 'app_credentials_rejected' and its time only: no breaker count, lastOkAt kept, a later ok supersedes it", async () => {
    const { state, clock } = await make();
    const t0 = clock.now();
    // A first note on a new row: closed, nothing counted.
    expect(await state.noteAuthFor('gmail', 'app_rejected', 'fp')).toEqual(CLOSED);
    expect(await state.healthFor(['gmail'])).toEqual([{ account: 'gmail', circuit: CLOSED, lastOkAt: null, lastErrorCode: 'app_credentials_rejected', lastErrorAt: t0 }]);
    clock.advance(1000);
    await state.noteAuthFor('m365', 'ok', 'fp');
    await state.noteAuthFor('m365', 'failed', 'fp');
    await state.noteAuthFor('m365', 'failed', 'fp');
    clock.advance(1000);
    // Two failures counted; app_rejected never makes it three (the breaker stays shut) and keeps lastOkAt.
    for (let i = 0; i < 5; i++) expect(await state.noteAuthFor('m365', 'app_rejected', 'other-fp')).toEqual({ open: false, consecutiveFailures: 2, openedAt: null });
    expect((await state.healthFor(['m365']))[0]).toMatchObject({ lastOkAt: t0 + 1000, lastErrorCode: 'app_credentials_rejected', lastErrorAt: t0 + 2000 });
    // The fingerprint was not replaced: the next failure with the old one continues the count.
    expect(await state.noteAuthFor('m365', 'failed', 'fp')).toMatchObject({ open: true, consecutiveFailures: 3 });
    clock.advance(1000);
    await state.noteAuthFor('gmail', 'ok', 'fp');
    expect((await state.healthFor(['gmail']))[0]).toMatchObject({ lastOkAt: t0 + 3000, lastErrorCode: 'app_credentials_rejected', lastErrorAt: t0 });
    // icloud: health only, today's breaker untouched.
    expect(await state.noteAuthFor('icloud', 'app_rejected', 'fp')).toEqual(CLOSED);
    expect((await state.getControl()).circuit).toEqual(CLOSED);
    await expectInvalid(state.noteAuthFor('m365', 'app-rejected' as 'ok', 'fp'));
    await expectInvalid(state.noteAuthFor('m365', 'app_rejected', ''));
  });

  it("one account's failures never open another's breaker, nor icloud's", async () => {
    const { state } = await make();
    await fails(state, 'm365', 'fp', 3);
    expect(await state.checkCircuitFor('gmail', 'fp')).toEqual(CLOSED);
    expect(await state.checkCircuitFor('icloud', 'fp')).toEqual(CLOSED);
    expect((await state.getControl()).circuit).toEqual(CLOSED);
    expect((await state.healthFor(['m365', 'gmail', 'icloud'])).map((h) => h.circuit.open)).toEqual([true, false, false]);
  });

  it('healthFor answers in input order, for 1 to 32 distinct accounts', async () => {
    const { state } = await make();
    await state.noteAuthFor('gmail', 'ok', 'fp');
    const accounts = Array.from({ length: 32 }, (_, i) => `acct-${String(i).padStart(2, '0')}`).reverse();
    expect((await state.healthFor(accounts)).map((h) => h.account)).toEqual(accounts);
    expect((await state.healthFor(['zz', 'gmail', 'icloud'])).map((h) => h.account)).toEqual(['zz', 'gmail', 'icloud']);
  });

  it('validates arguments and changes nothing on a violation', async () => {
    const { state } = await make();
    for (const a of ['', 'M365', 'x', `${LONG_ACCOUNT}c`, '1abc', 'a_b', 'icloud ', 5, null]) {
      await expectInvalid(state.checkCircuitFor(a as string, 'fp'));
      await expectInvalid(state.noteAuthFor(a as string, 'failed', 'fp'));
      await expectInvalid(state.resetCircuitFor(a as string));
      await expectInvalid(state.healthFor([a as string]));
    }
    await expectInvalid(state.noteAuthFor('m365', 'maybe' as 'ok', 'fp'));
    await expectInvalid(state.noteAuthFor('m365', 'failed', ''));
    await expectInvalid(state.noteAuthFor('m365', 'failed', 'f'.repeat(513)));
    await expectInvalid(state.checkCircuitFor('m365', ''));
    await expectInvalid(state.healthFor([]));
    await expectInvalid(state.healthFor(Array.from({ length: 33 }, (_, i) => `acct-${i}`)));
    await expectInvalid(state.healthFor(['m365', 'm365']));
    await expectInvalid(state.healthFor('m365' as unknown as string[]));
    expect(await state.noteAuthFor(LONG_ACCOUNT, 'failed', 'fp')).toMatchObject({ consecutiveFailures: 1 });
    expect((await state.healthFor(['m365', 'icloud'])).map((h) => h.lastErrorAt)).toEqual([null, null]);
  });

  it('concurrent failures are counted exactly', async () => {
    const { state } = await make();
    const r = await Promise.all(Array.from({ length: 5 }, () => state.noteAuthFor('m365', 'failed', 'fp')));
    expect(r.map((x) => x.consecutiveFailures).sort()).toEqual([1, 2, 3, 4, 5]);
    expect(await state.checkCircuitFor('m365', 'fp')).toMatchObject({ open: true, consecutiveFailures: 5 });
  });
});

describeBoth('icloud circuit: the legacy alias (schema v4)', (make) => {
  it("noteAuthFor('icloud') writes today's breaker, and the legacy methods see it", async () => {
    const { state, clock } = await make();
    const opened = clock.now();
    await fails(state, 'icloud', 'fp', 3);
    expect((await state.getControl()).circuit).toEqual({ open: true, consecutiveFailures: 3, openedAt: opened });
    expect(await state.checkCircuit('fp')).toEqual({ open: true, consecutiveFailures: 3, openedAt: opened });
    expect((await state.noteAppleAuth('imap', 'failed', 'fp')).consecutiveFailures).toBe(4);
  });

  it('noteAppleAuth writes the breaker that checkCircuitFor / healthFor read for icloud', async () => {
    const { state, clock } = await make();
    for (let i = 0; i < 3; i++) await state.noteAppleAuth('smtp', 'failed', 'fp');
    const open = { open: true, consecutiveFailures: 3, openedAt: clock.now() };
    expect(await state.checkCircuitFor('icloud', 'fp')).toEqual(open);
    expect(await state.healthFor(['icloud'])).toEqual([{ account: 'icloud', circuit: open, lastOkAt: null, lastErrorCode: null, lastErrorAt: null }]);
    // A credential change seen through either method closes the same breaker.
    expect(await state.checkCircuitFor('icloud', 'fp-new')).toEqual(CLOSED);
    expect(await state.checkCircuit('fp-new')).toEqual(CLOSED);
  });

  it('the legacy and the new methods are interchangeable, call by call', async () => {
    const a = await make();
    const b = await make();
    const script: [(s: BridgeStateApi) => Promise<unknown>, (s: BridgeStateApi) => Promise<unknown>][] = [
      [(s) => s.noteAppleAuth('imap', 'failed', 'fp'), (s) => s.noteAuthFor('icloud', 'failed', 'fp')],
      [(s) => s.noteAppleAuth('imap', 'failed', 'fp'), (s) => s.noteAuthFor('icloud', 'failed', 'fp')],
      [(s) => s.checkCircuit('fp'), (s) => s.checkCircuitFor('icloud', 'fp')],
      [(s) => s.noteAppleAuth('caldav', 'failed', 'fp'), (s) => s.noteAuthFor('icloud', 'failed', 'fp')],
      [(s) => s.checkCircuit('fp'), (s) => s.checkCircuitFor('icloud', 'fp')],
      [(s) => s.noteAppleAuth('imap', 'failed', 'fp-2'), (s) => s.noteAuthFor('icloud', 'failed', 'fp-2')],
      [(s) => s.checkCircuit('fp-3'), (s) => s.checkCircuitFor('icloud', 'fp-3')],
      [(s) => s.noteAppleAuth('imap', 'failed', 'fp-3'), (s) => s.noteAuthFor('icloud', 'failed', 'fp-3')],
      [async (s) => { await s.resetCircuit(); return null; }, async (s) => { await s.resetCircuitFor('icloud'); return null; }],
      [(s) => s.checkCircuit('fp-3'), (s) => s.checkCircuitFor('icloud', 'fp-3')],
      [(s) => s.noteAppleAuth('imap', 'ok', 'fp-3'), (s) => s.noteAuthFor('icloud', 'ok', 'fp-3')],
    ];
    for (const [legacy, next] of script) {
      a.clock.advance(1000);
      b.clock.advance(1000);
      expect(await next(b.state)).toEqual(await legacy(a.state));
      expect((await b.state.getControl()).circuit).toEqual((await a.state.getControl()).circuit);
    }
  });

  it("icloud's health is recorded, but its breaker never leaves the control row", async () => {
    const { state, clock } = await make();
    const t = clock.now();
    await state.noteAuthFor('icloud', 'ok', 'fp');
    await fails(state, 'icloud', 'fp', 3);
    expect(await state.healthFor(['icloud'])).toEqual([{
      account: 'icloud', circuit: { open: true, consecutiveFailures: 3, openedAt: t }, lastOkAt: t, lastErrorCode: 'upstream_auth_failed', lastErrorAt: t,
    }]);
    await state.resetCircuitFor('icloud');
    expect((await state.getControl()).circuit).toEqual(CLOSED);
    expect((await state.healthFor(['icloud']))[0]).toMatchObject({ circuit: CLOSED, lastOkAt: t, lastErrorAt: t });
  });
});

describe('per-account circuits (real object only)', () => {
  it("icloud's circuits row holds health only; its breaker stays in control; checks write nothing", async () => {
    const s = await makeReal();
    const t = s.clock.now();
    await s.state.checkCircuitFor('m365', 'fp');
    expect(await count(s, 'circuits')).toBe(0);
    await fails(s.state, 'icloud', 'fp', 3);
    expect(await sql(s, 'SELECT * FROM circuits')).toEqual([{
      account: 'icloud', open: 0, failures: 0, opened_at: null, fp: null, last_ok_at: null, last_error_code: 'upstream_auth_failed', last_error_at: t,
    }]);
    expect(await sql(s, 'SELECT circuit_open, circuit_failures, circuit_opened_at, circuit_fp FROM control')).toEqual([
      { circuit_open: 1, circuit_failures: 3, circuit_opened_at: t, circuit_fp: 'fp' },
    ]);
    await fails(s.state, 'm365', 'fp-m', 1);
    expect(await sql(s, `SELECT * FROM circuits WHERE account = 'm365'`)).toEqual([{
      account: 'm365', open: 0, failures: 1, opened_at: null, fp: 'fp-m', last_ok_at: null, last_error_code: 'upstream_auth_failed', last_error_at: t,
    }]);
  });

  it('keeps at most 256 rows: a 256th other account is refused, icloud and existing accounts still record', async () => {
    const s = await makeReal();
    await s.direct(async (api) => {
      for (let i = 0; i < 255; i++) await api.noteAuthFor(`acct-${i}`, 'failed', 'fp');
    });
    expect(await count(s, 'circuits')).toBe(255);
    const e: unknown = await s.state.noteAuthFor('acct-new', 'failed', 'fp').then(() => undefined, (err: unknown) => err);
    expect(String((e as Error).message)).toMatch(/circuit store full/);
    expect(await count(s, 'circuits')).toBe(255);
    expect((await s.state.noteAuthFor('acct-7', 'failed', 'fp')).consecutiveFailures).toBe(2);
    await s.state.noteAuthFor('icloud', 'ok', 'fp');
    expect(await count(s, 'circuits')).toBe(256);
    // A refused account reads as closed and is still checkable (checks never write).
    expect(await s.state.checkCircuitFor('acct-new', 'fp')).toEqual(CLOSED);
  });
});

describe('per-account circuits (fake only)', () => {
  it('mirrors the 256-row bound', async () => {
    const s = makeFake();
    for (let i = 0; i < 255; i++) await s.state.noteAuthFor(`acct-${i}`, 'failed', 'fp');
    const e: unknown = await s.state.noteAuthFor('acct-new', 'failed', 'fp').then(() => undefined, (err: unknown) => err);
    expect(String((e as Error).message)).toMatch(/circuit store full/);
    await s.state.noteAuthFor('icloud', 'ok', 'fp');
    expect(await s.state.checkCircuitFor('acct-new', 'fp')).toEqual(CLOSED);
  });
});

/** A sparse array of length 3 with a hole at index 1. */
const holeMiddle = (a: string, b: string): string[] => {
  const x: string[] = [];
  x[0] = a;
  x[2] = b;
  return x;
};
/** A sparse array of length 2 whose last index is a hole. */
const holeTrailing = (a: string): string[] => {
  const x: string[] = [a];
  x.length = 2;
  return x;
};

describeBoth('healthFor rejects every sparse, undefined or null item (schema v4)', (make) => {
  it('a hole in the middle, a trailing hole, undefined and null items are invalid arguments', async () => {
    const { state } = await make();
    await state.noteAuthFor('work', 'failed', 'fp');
    await expectInvalid(state.healthFor(holeMiddle('work', 'home')));
    await expectInvalid(state.healthFor(holeTrailing('work')));
    await expectInvalid(state.healthFor(new Array<string>(1)));   // a single hole
    await expectInvalid(state.healthFor([undefined] as unknown as string[]));
    await expectInvalid(state.healthFor(['work', undefined, 'home'] as unknown as string[]));
    await expectInvalid(state.healthFor([null] as unknown as string[]));
    await expectInvalid(state.healthFor(['work', null, 'home'] as unknown as string[]));
    await expectInvalid(state.healthFor(['work', null] as unknown as string[]));
    // The dense array of the same accounts is fine, and nothing above changed anything.
    const h = await state.healthFor(['work', 'home']);
    expect(h.map((x) => x.account)).toEqual(['work', 'home']);
    expect(h[0]!.lastErrorCode).toBe('upstream_auth_failed');
    expect(h[1]).toEqual({ account: 'home', circuit: CLOSED, lastOkAt: null, lastErrorCode: null, lastErrorAt: null });
  });
});

describe('icloud circuits row: health only (real object only)', () => {
  it("opening icloud's breaker through the legacy path leaves its circuits row reading closed, while healthFor reports it open", async () => {
    const s = await makeReal();
    const t = s.clock.now();
    await s.state.noteAuthFor('icloud', 'ok', 'fp');   // creates icloud's health row
    for (let i = 0; i < 3; i++) await s.state.noteAppleAuth('imap', 'failed', 'fp');   // the legacy path: the control row
    const row = { account: 'icloud', open: 0, failures: 0, opened_at: null, fp: null, last_ok_at: t, last_error_code: null, last_error_at: null };
    expect(await sql(s, `SELECT * FROM circuits WHERE account = 'icloud'`)).toEqual([row]);
    expect(await sql(s, 'SELECT circuit_open, circuit_failures, circuit_opened_at, circuit_fp FROM control')).toEqual([
      { circuit_open: 1, circuit_failures: 3, circuit_opened_at: t, circuit_fp: 'fp' },
    ]);
    expect(await s.state.healthFor(['icloud'])).toEqual([{
      account: 'icloud', circuit: { open: true, consecutiveFailures: 3, openedAt: t }, lastOkAt: t, lastErrorCode: null, lastErrorAt: null,
    }]);
    // The new path agrees, and a whole-table scan would still see a closed breaker in the row.
    expect(await s.state.checkCircuitFor('icloud', 'fp')).toEqual({ open: true, consecutiveFailures: 3, openedAt: t });
    expect(await sql(s, `SELECT * FROM circuits WHERE account = 'icloud'`)).toEqual([row]);
  });
});
