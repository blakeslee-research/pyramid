// The link scope update (schema v6 addition over the v4 `links` table, Run 2 deploy S1a; no caller until S1b): replaces the
// granted scopes of a link only while that link (by linkId) is still the account's current one, in the stored format linkPut
// uses (sorted, de-duplicated JSON), and refuses icloud, a malformed linkId, and any scopes array that is not a dense plain
// array of 1-32 valid scopes. Every shared case runs against the real object and the fake.
import { describe, expect, it } from 'vitest';
import { describeBoth, expectInvalid, makeReal, sql } from './helpers';

const SEALED = `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`;
const READ = ['https://graph.microsoft.com/Mail.Read', 'offline_access'];
const WRITE = ['https://graph.microsoft.com/Mail.ReadWrite', 'https://graph.microsoft.com/Mail.Send', 'offline_access'];
const OTHER_ID = 'A'.repeat(22);

describeBoth('linkScopesSet (schema v6)', (make) => {
  it('replaces the scopes of the current link, sorted and de-duplicated, and moves updatedAt only', async () => {
    const { state, clock } = await make();
    const l = await state.linkPut('work', 'microsoft', 'owner@work.example', SEALED, READ);
    clock.advance(10_000);
    expect(await state.linkScopesSet('work', l.linkId, ['offline_access', ...WRITE, 'offline_access'])).toBe(true);
    expect(await state.linkGet('work')).toEqual({ ...l, sealed: SEALED, scopes: [...WRITE].sort(), updatedAt: l.linkedAt + 10_000 });
    expect((await state.linkList())[0]!.scopes).toEqual([...WRITE].sort());
    // Again, narrower: one scope is enough.
    expect(await state.linkScopesSet('work', l.linkId, ['offline_access'])).toBe(true);
    expect((await state.linkGet('work'))!.scopes).toEqual(['offline_access']);
  });

  it('compare-and-set on the linkId: a re-link, an unlink or another link\'s id wins, and nothing is written', async () => {
    const { state } = await make();
    const a = await state.linkPut('work', 'microsoft', 'owner@work.example', SEALED, READ);
    const b = await state.linkPut('work', 'microsoft', 'owner@work.example', SEALED, READ);   // re-link: new linkId
    expect(await state.linkScopesSet('work', a.linkId, WRITE)).toBe(false);
    expect((await state.linkGet('work'))!.scopes).toEqual(READ);
    const c = await state.linkPut('gmail', 'google', 'owner@corp.example', SEALED, ['openid']);
    expect(await state.linkScopesSet('work', c.linkId, WRITE)).toBe(false);
    expect(await state.linkScopesSet('work', OTHER_ID, WRITE)).toBe(false);
    expect((await state.linkGet('work'))).toMatchObject({ scopes: READ, linkId: b.linkId, updatedAt: b.updatedAt });
    expect((await state.linkGet('gmail'))!.scopes).toEqual(['openid']);
    // No row: false, and no row is created.
    expect(await state.linkScopesSet('never-linked', b.linkId, WRITE)).toBe(false);
    expect(await state.linkGet('never-linked')).toBeNull();
    expect(await state.linkDelete('work')).toBe(true);
    expect(await state.linkScopesSet('work', b.linkId, WRITE)).toBe(false);
    expect(await state.linkGet('work')).toBeNull();
  });

  it('refuses icloud, invalid account ids and malformed linkIds', async () => {
    const { state } = await make();
    const l = await state.linkPut('work', 'microsoft', 'owner@work.example', SEALED, READ);
    for (const a of ['icloud', '', 'W', 'w', 'wo_rk', null, undefined, 1]) await expectInvalid(state.linkScopesSet(a as string, l.linkId, WRITE));
    for (const id of ['', 'A'.repeat(21), 'A'.repeat(23), `${'A'.repeat(21)}=`, `${'A'.repeat(21)}+`, null, undefined, 22]) {
      await expectInvalid(state.linkScopesSet('work', id as string, WRITE));
    }
    expect((await state.linkGet('work'))!.scopes).toEqual(READ);
  });

  it('refuses scopes that are not 1-32 valid scopes in a dense array, and then writes nothing', async () => {
    const { state } = await make();
    const l = await state.linkPut('work', 'microsoft', 'owner@work.example', SEALED, READ);
    const sparse: string[] = ['offline_access'];
    sparse[2] = 'openid';   // index 1 is a hole
    const trailingHole = ['openid'];
    trailingHole.length = 2;
    const bad: unknown[] = [
      [], Array.from({ length: 33 }, (_v, i) => `scope-${i}`), sparse, trailingHole, [''], ['has space'], ['x'.repeat(257)],
      [`tab${String.fromCharCode(9)}`], [`e${String.fromCharCode(0xe9)}`], [null], [undefined], [1], [['openid']], [{}],
      'openid', null, undefined, { 0: 'openid', length: 1 }, new Set(['openid']),
    ];
    for (const sc of bad) await expectInvalid(state.linkScopesSet('work', l.linkId, sc as string[]));
    expect(await state.linkGet('work')).toMatchObject({ scopes: READ, updatedAt: l.updatedAt });
    // The bounds themselves are accepted: 32 scopes, a 256-character scope.
    const many = Array.from({ length: 32 }, (_v, i) => `scope-${String(i).padStart(2, '0')}`);
    expect(await state.linkScopesSet('work', l.linkId, many)).toBe(true);
    expect((await state.linkGet('work'))!.scopes).toEqual(many);
    expect(await state.linkScopesSet('work', l.linkId, ['x'.repeat(256)])).toBe(true);
  });

  it('refuses an array with an inherited entry or a foreign prototype (checked on the instance itself, no RPC copy)', async () => {
    const s = await make();
    const l = await s.state.linkPut('work', 'microsoft', 'owner@work.example', SEALED, READ);
    const outcome = (sc: unknown): Promise<unknown> =>
      s.direct((api) => api.linkScopesSet('work', l.linkId, sc as string[])).then((v) => v, (e: unknown) => e);
    // A hole whose index is inherited from the prototype chain.
    const inherited: string[] = ['offline_access'];
    inherited.length = 2;
    Object.setPrototypeOf(inherited, Object.assign(Object.create(Array.prototype) as object, { 1: 'openid' }));
    // An array subclass instance.
    class Scopes extends Array<string> {}
    const sub = Scopes.from(['openid']);
    for (const sc of [inherited, sub]) {
      const e = await outcome(sc);
      expect(e).toBeInstanceOf(Error);
      expect(String((e as Error).message)).toMatch(/invalid argument/);
    }
    expect((await s.state.linkGet('work'))!.scopes).toEqual(READ);
  });
});

describe('linkScopesSet: storage (real object)', () => {
  it('writes the scopes in linkPut\'s stored format and touches no other column or row', async () => {
    const s = await makeReal();
    const l = await s.state.linkPut('work', 'microsoft', 'owner@work.example', SEALED, READ);
    await s.state.linkPut('gmail', 'google', 'owner@corp.example', SEALED, ['openid']);
    const before = await sql(s, 'SELECT * FROM links ORDER BY account');
    s.clock.advance(1_000);
    expect(await s.state.linkScopesSet('work', l.linkId, ['b', 'a', 'b'])).toBe(true);
    const after = await sql(s, 'SELECT * FROM links ORDER BY account');
    expect(after[0]).toEqual(before[0]);   // gmail
    expect(after[1]).toEqual({ ...before[1], scopes: '["a","b"]', updated_at: l.linkedAt + 1_000 });
  });
});
