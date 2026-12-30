// Sealed panel secrets (schema v6 `sealed_secrets`, Run 2 deploy S1a; no caller until S1b): opaque sealed values under a
// fixed name grammar, at most 256 rows (a new name beyond that is refused, replacing an existing one always fits), and a
// list that never carries a value (SEC-114, storage half). Every case runs against the real object and the fake.
import { describe, expect, it } from 'vitest';
import type { BridgeStateApi } from '../../../src/core/state';
import { count, describeBoth, expectInvalid, makeReal, sql } from './helpers';

/** Today's sealed form (`s1.<iv>.<ciphertext>`, as src/gateway/oauth/seal.ts writes it); no real secret. */
const SEALED = `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`;
const SEALED_2 = `s1.${'C'.repeat(16)}.${'D'.repeat(64)}`;

async function rejection(p: Promise<unknown>): Promise<unknown> {
  return p.then(() => undefined, (e: unknown) => e);
}

/** Puts `n` secrets `app:s-<i>` (through the instance on the real object: no RPC hop). */
async function putMany(direct: <R>(fn: (api: BridgeStateApi) => Promise<R>) => Promise<R>, n: number): Promise<void> {
  await direct(async (api) => {
    for (let i = 0; i < n; i++) await api.secretPut(`app:s-${String(i).padStart(3, '0')}`, SEALED);
  });
}

describeBoth('sealed secrets (schema v6)', (make) => {
  it('is empty at first', async () => {
    const { state } = await make();
    expect(await state.secretList()).toEqual([]);
    expect(await state.secretGet('app:google')).toBeNull();
    expect(await state.secretDelete('app:google')).toBe(false);
  });

  it('puts, gets, replaces and deletes; the put returns the name and its time', async () => {
    const { state, clock } = await make();
    expect(await state.secretPut('app:google', SEALED)).toEqual({ name: 'app:google', at: clock.now() });
    const at1 = clock.now();
    expect(await state.secretGet('app:google')).toEqual({ sealed: SEALED, at: at1 });
    clock.advance(5_000);
    expect(await state.secretPut('app:google', SEALED_2)).toEqual({ name: 'app:google', at: at1 + 5_000 });
    expect(await state.secretGet('app:google')).toEqual({ sealed: SEALED_2, at: at1 + 5_000 });
    expect(await state.secretList()).toEqual([{ name: 'app:google', at: at1 + 5_000 }]);
    expect(await state.secretDelete('app:google')).toBe(true);
    expect(await state.secretDelete('app:google')).toBe(false);
    expect(await state.secretGet('app:google')).toBeNull();
    expect(await state.secretList()).toEqual([]);
  });

  it('lists names and times only, ordered by name, never a value', async () => {
    const { state, clock } = await make();
    const names = ['tool:weather.key', 'acct:work-mail', 'app:microsoft', 'app:google', 'acct:gmail:alt'];
    for (const n of names) {
      clock.advance(1);
      await state.secretPut(n, n.startsWith('app') ? SEALED : SEALED_2);
    }
    const list = await state.secretList();
    expect(list.map((e) => e.name)).toEqual([...names].sort());
    for (const e of list) expect(Object.keys(e).sort()).toEqual(['at', 'name']);
    const text = JSON.stringify(list);
    expect(text).not.toContain(SEALED);
    expect(text).not.toContain(SEALED_2);
    expect(text).not.toContain('s1.');
  });

  it('the name grammar: app:, tool: or acct:, then 1-95 of [a-z0-9:_.-] starting with a letter or digit', async () => {
    const { state } = await make();
    for (const good of ['app:google', 'tool:x', 'acct:0', 'app:a.b_c-d:e', `app:${'a'.repeat(95)}`, 'acct:work:client-2']) {
      expect(await state.secretPut(good, SEALED), good).toMatchObject({ name: good });
    }
    const bad = [
      '', 'app:', 'app', 'apps:x', 'App:x', 'APP:x', 'app:X', 'app:.x', 'app:-x', 'app:_x', 'app::x', 'app:x y', 'app:x/y', 'app:x@y',
      `app:${'a'.repeat(96)}`, 'secret:x', 'tools:x', 'account:x', ' app:x', 'app:x ', `app:x${String.fromCharCode(10)}`, `app:${String.fromCharCode(0xe9)}`,
    ];
    for (const n of bad) {
      await expectInvalid(state.secretPut(n, SEALED));
      await expectInvalid(state.secretGet(n));
      await expectInvalid(state.secretDelete(n));
    }
    for (const n of [null, undefined, 1, {}, ['app:x']]) {
      await expectInvalid(state.secretPut(n as unknown as string, SEALED));
      await expectInvalid(state.secretGet(n as unknown as string));
      await expectInvalid(state.secretDelete(n as unknown as string));
    }
    expect(await state.secretList()).toHaveLength(6);
  });

  it('the sealed grammar: s1. then one or more dot-separated base64url segments, at most 16,384 characters', async () => {
    const { state } = await make();
    const good = [
      's1.A',                                         // one segment
      SEALED,                                         // two segments: today's s1.<iv>.<ciphertext>
      `s1.k1.${'A'.repeat(16)}.${'B'.repeat(40)}`,    // three segments (a later key id)
      's1.a-b_c.0',
      `s1.${'A'.repeat(16_381)}`,                     // exactly 16,384 characters
    ];
    for (const s of good) expect(await state.secretPut('app:ok', s), s.slice(0, 40)).toMatchObject({ name: 'app:ok' });
    expect((await state.secretGet('app:ok'))!.sealed).toHaveLength(16_384);
    const bad = [
      '', 's1.', 's1', 's1..A', 's1.A.', 's1.A..B', '.s1.A', 's2.A', 'S1.A', 's1A', 's1:A', 'x1.A', 's1.A=', 's1.A+B', 's1.A/B', 's1.A B',
      `s1.${'A'.repeat(16_382)}`,                     // 16,385 characters
      `s1.${'A'.repeat(16)}.${'B'.repeat(40)}${String.fromCharCode(10)}`, ` ${SEALED}`, 'plaintext-secret',
    ];
    for (const s of bad) await expectInvalid(state.secretPut('app:bad', s));
    for (const s of [null, undefined, 1, {}, [SEALED]]) await expectInvalid(state.secretPut('app:bad', s as unknown as string));
    expect(await state.secretGet('app:bad')).toBeNull();
  });

  it('at most 256 rows: a new name beyond them is refused, replacing an existing name always fits, a delete frees a place', async () => {
    const s = await make();
    await putMany(s.direct, 256);
    expect(await s.state.secretList()).toHaveLength(256);
    const full = await rejection(s.state.secretPut('app:one-more', SEALED));
    expect(full).toBeInstanceOf(Error);
    expect(String((full as Error).message)).toMatch(/secret store full/);
    expect(await s.state.secretGet('app:one-more')).toBeNull();
    // Replacing an existing name always fits, at the bound.
    s.clock.advance(1_000);
    expect(await s.state.secretPut('app:s-000', SEALED_2)).toEqual({ name: 'app:s-000', at: s.clock.now() });
    expect(await s.state.secretGet('app:s-000')).toEqual({ sealed: SEALED_2, at: s.clock.now() });
    expect(await s.state.secretList()).toHaveLength(256);
    // A delete frees exactly one place.
    expect(await s.state.secretDelete('app:s-255')).toBe(true);
    expect(await s.state.secretPut('app:one-more', SEALED)).toMatchObject({ name: 'app:one-more' });
    expect(String(await rejection(s.state.secretPut('app:two-more', SEALED)))).toMatch(/secret store full/);
    expect(await s.state.secretList()).toHaveLength(256);
  });
});

describe('sealed secrets: storage (real object)', () => {
  it('stores one row per name, exactly the sealed text, and nothing else', async () => {
    const s = await makeReal();
    await s.state.secretPut('app:google', SEALED);
    await s.state.secretPut('acct:work', SEALED_2);
    expect(await sql(s, 'SELECT name, sealed, at FROM sealed_secrets ORDER BY name')).toEqual([
      { name: 'acct:work', sealed: SEALED_2, at: s.clock.now() }, { name: 'app:google', sealed: SEALED, at: s.clock.now() },
    ]);
  });

  it('a refused put (full store, bad name, bad sealed value) writes nothing', async () => {
    const s = await makeReal();
    await putMany(s.direct, 256);
    const before = await sql(s, 'SELECT * FROM sealed_secrets ORDER BY name');
    expect(String(await rejection(s.state.secretPut('app:extra', SEALED)))).toMatch(/secret store full/);
    await expectInvalid(s.state.secretPut('bad', SEALED));
    await expectInvalid(s.state.secretPut('app:s-000', 'not-sealed'));
    expect(await sql(s, 'SELECT * FROM sealed_secrets ORDER BY name')).toEqual(before);
    expect(await count(s, 'sealed_secrets')).toBe(256);
  });
});
