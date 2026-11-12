// Per-account contact summary index (schema v4 `card_index2`, GATEWAY-DESIGN §13.1): the same rules as today's index
// (one collection at a time, ≤ 500 operations per apply, atomic), per account. The legacy alias `icloud` reads and
// writes today's `card_index` rows with today's logic, so cardIndexGet/cardIndexApply and the new methods are
// interchangeable for it; another account never touches them, and accounts are isolated from each other.
import { runInDurableObject } from 'cloudflare:test';
import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import type { Env } from '../../../src/core/env';
import type { BridgeStateApi, CardIndexEntry } from '../../../src/core/state';
import { BridgeStateD2 } from '../../fixtures/bridge-state-d2';
import { count, describeBoth, expectInvalid, makeReal, sql } from './helpers';

const COL = '/123/carddavhome/card/';
const OTHER = '/999/card/';
const entry = (href: string, etag = '"e1"', summaryJson = '{"v":1}'): CardIndexEntry => ({ href, etag, summaryJson });

describeBoth('per-account card index (schema v4)', (make) => {
  it('applies upserts and deletes and returns entries sorted by href', async () => {
    const { state } = await make();
    expect(await state.cardIndex2Get('gmail', COL)).toEqual([]);
    await state.cardIndex2Apply('gmail', COL, [entry(`${COL}B.vcf`), entry(`${COL}A.vcf`), entry(`${COL}C.vcf`)], []);
    expect((await state.cardIndex2Get('gmail', COL)).map((e) => e.href)).toEqual([`${COL}A.vcf`, `${COL}B.vcf`, `${COL}C.vcf`]);
    await state.cardIndex2Apply('gmail', COL, [entry(`${COL}A.vcf`, '"e2"', '{"v":1,"fn":"x"}')], [`${COL}B.vcf`, `${COL}missing.vcf`]);
    expect(await state.cardIndex2Get('gmail', COL)).toEqual([entry(`${COL}A.vcf`, '"e2"', '{"v":1,"fn":"x"}'), entry(`${COL}C.vcf`)]);
  });

  it('deletes before upserting within one apply, and sorts by UTF-16 code units', async () => {
    const { state } = await make();
    await state.cardIndex2Apply('m365', COL, [entry(`${COL}A.vcf`, '"new"')], [`${COL}A.vcf`]);
    expect(await state.cardIndex2Get('m365', COL)).toEqual([entry(`${COL}A.vcf`, '"new"')]);
    const hrefs = [`${COL}\u{1F600}.vcf`, `${COL}Ａ.vcf`, `${COL}a.vcf`];
    await state.cardIndex2Apply('m365', COL, hrefs.map((h) => entry(h)), []);
    expect((await state.cardIndex2Get('m365', COL)).map((e) => e.href)).toEqual([...hrefs, `${COL}A.vcf`].sort());
  });

  it("an account's other collections are cleared on read and on apply, and only that account's", async () => {
    const { state } = await make();
    await state.cardIndex2Apply('gmail', COL, [entry(`${COL}G.vcf`)], []);
    await state.cardIndex2Apply('m365', COL, [entry(`${COL}M.vcf`)], []);
    await state.cardIndexApply(COL, [entry(`${COL}I.vcf`)], []);
    // Reading another collection for gmail clears gmail's COL rows only.
    expect(await state.cardIndex2Get('gmail', OTHER)).toEqual([]);
    expect(await state.cardIndex2Get('gmail', COL)).toEqual([]);
    expect(await state.cardIndex2Get('m365', COL)).toEqual([entry(`${COL}M.vcf`)]);
    expect(await state.cardIndexGet(COL)).toEqual([entry(`${COL}I.vcf`)]);
    // Applying another collection for m365 drops m365's old one only.
    await state.cardIndex2Apply('m365', OTHER, [entry(`${OTHER}X.vcf`)], []);
    expect(await state.cardIndex2Get('m365', OTHER)).toEqual([entry(`${OTHER}X.vcf`)]);
    expect(await state.cardIndex2Get('m365', COL)).toEqual([]);
    expect(await state.cardIndex2Get('icloud', COL)).toEqual([entry(`${COL}I.vcf`)]);
  });

  it('a second account is isolated from the first and from icloud, even for the same collection and href', async () => {
    const { state } = await make();
    await state.cardIndex2Apply('icloud', COL, [entry(`${COL}A.vcf`, '"icloud"')], []);
    await state.cardIndex2Apply('gmail', COL, [entry(`${COL}A.vcf`, '"gmail"')], []);
    await state.cardIndex2Apply('m365', COL, [entry(`${COL}A.vcf`, '"m365"')], []);
    expect(await state.cardIndex2Get('icloud', COL)).toEqual([entry(`${COL}A.vcf`, '"icloud"')]);
    expect(await state.cardIndex2Get('gmail', COL)).toEqual([entry(`${COL}A.vcf`, '"gmail"')]);
    expect(await state.cardIndex2Get('m365', COL)).toEqual([entry(`${COL}A.vcf`, '"m365"')]);
    await state.cardIndex2Apply('gmail', COL, [], [`${COL}A.vcf`]);
    expect(await state.cardIndex2Get('gmail', COL)).toEqual([]);
    expect(await state.cardIndex2Get('m365', COL)).toEqual([entry(`${COL}A.vcf`, '"m365"')]);
    expect(await state.cardIndexGet(COL)).toEqual([entry(`${COL}A.vcf`, '"icloud"')]);
  });

  it('accepts 500 operations and the maximum sizes', async () => {
    const { state } = await make();
    const ups = Array.from({ length: 499 }, (_, i) => entry(`${COL}${String(i).padStart(3, '0')}.vcf`));
    await state.cardIndex2Apply('gmail', COL, ups, [`${COL}gone.vcf`]);
    expect(await state.cardIndex2Get('gmail', COL)).toHaveLength(499);
    const href = `${COL}${'h'.repeat(2048 - COL.length)}`;
    await state.cardIndex2Apply('gmail', COL, [entry(href, 'e'.repeat(512), 's'.repeat(65_536))], []);
    expect((await state.cardIndex2Get('gmail', COL)).find((e) => e.href === href)).toEqual(entry(href, 'e'.repeat(512), 's'.repeat(65_536)));
  });

  it('validates arguments (the same limits as today) and applies nothing on a violation', async () => {
    const { state } = await make();
    for (const account of ['gmail', 'icloud']) {
      await state.cardIndex2Apply(account, COL, [entry(`${COL}keep.vcf`)], []);
      await expectInvalid(state.cardIndex2Apply(account, COL, Array.from({ length: 501 }, (_, i) => entry(`${COL}${i}.vcf`)), []));
      await expectInvalid(state.cardIndex2Apply(account, COL, Array.from({ length: 300 }, (_, i) => entry(`${COL}${i}.vcf`)),
        Array.from({ length: 201 }, (_, i) => `${COL}d${i}.vcf`)));
      await expectInvalid(state.cardIndex2Apply(account, COL, [entry(`${COL}ok.vcf`), entry('h'.repeat(2049))], []));
      await expectInvalid(state.cardIndex2Apply(account, COL, [entry(`${COL}ok.vcf`, '')], []));
      await expectInvalid(state.cardIndex2Apply(account, COL, [entry(`${COL}ok.vcf`, 'e'.repeat(513))], []));
      await expectInvalid(state.cardIndex2Apply(account, COL, [entry(`${COL}ok.vcf`, '"e"', 's'.repeat(65_537))], []));
      await expectInvalid(state.cardIndex2Apply(account, COL, [entry(`${COL}ok.vcf`, '"e"', '')], []));
      await expectInvalid(state.cardIndex2Apply(account, COL, [null as unknown as CardIndexEntry], []));
      await expectInvalid(state.cardIndex2Apply(account, COL, [], [`${COL}keep.vcf`, '']));
      await expectInvalid(state.cardIndex2Apply(account, COL, 'x' as unknown as CardIndexEntry[], []));
      await expectInvalid(state.cardIndex2Apply(account, '', [], []));
      await expectInvalid(state.cardIndex2Apply(account, 'c'.repeat(2049), [], []));
      await expectInvalid(state.cardIndex2Get(account, ''));
      // A refused apply to another collection does not clear this one either.
      await expectInvalid(state.cardIndex2Apply(account, OTHER, [entry('')], []));
      expect(await state.cardIndex2Get(account, COL)).toEqual([entry(`${COL}keep.vcf`)]);
    }
    for (const a of ['', 'Gmail', 'x', `a${'b'.repeat(31)}`, '1abc', 'icloud ', 5, null]) {
      await expectInvalid(state.cardIndex2Get(a as string, COL));
      await expectInvalid(state.cardIndex2Apply(a as string, COL, [], []));
    }
  });
});

describeBoth('icloud card index: the legacy alias (schema v4)', (make) => {
  it('cardIndex2Apply/Get for icloud read and write the rows cardIndexApply/Get use', async () => {
    const { state } = await make();
    await state.cardIndex2Apply('icloud', COL, [entry(`${COL}A.vcf`)], []);
    expect(await state.cardIndexGet(COL)).toEqual([entry(`${COL}A.vcf`)]);
    await state.cardIndexApply(COL, [entry(`${COL}B.vcf`)], [`${COL}A.vcf`]);
    expect(await state.cardIndex2Get('icloud', COL)).toEqual([entry(`${COL}B.vcf`)]);
    // Today's behaviour, unchanged: another collection's rows are cleared on read and on apply.
    expect(await state.cardIndex2Get('icloud', OTHER)).toEqual([]);
    expect(await state.cardIndexGet(COL)).toEqual([]);
  });

  it('the legacy and the new methods are interchangeable, call by call', async () => {
    const a = await make();
    const b = await make();
    type Step = [(s: BridgeStateApi) => Promise<unknown>, (s: BridgeStateApi) => Promise<unknown>];
    const apply = (col: string, ups: CardIndexEntry[], dels: string[]): Step =>
      [(s) => s.cardIndexApply(col, ups, dels), (s) => s.cardIndex2Apply('icloud', col, ups, dels)];
    const get = (col: string): Step => [(s) => s.cardIndexGet(col), (s) => s.cardIndex2Get('icloud', col)];
    const script: Step[] = [
      get(COL), apply(COL, [entry(`${COL}B.vcf`), entry(`${COL}A.vcf`)], []), get(COL), apply(COL, [entry(`${COL}A.vcf`, '"e9"')], [`${COL}B.vcf`]),
      get(COL), get(OTHER), get(COL), apply(OTHER, [entry(`${OTHER}X.vcf`)], []), apply(COL, [entry(`${COL}C.vcf`)], []), get(OTHER), get(COL),
    ];
    for (const [legacy, next] of script) {
      expect(await next(b.state)).toEqual(await legacy(a.state));
      expect(await b.state.cardIndexGet(COL)).toEqual(await a.state.cardIndexGet(COL));
    }
  });
});

describe('per-account card index (real object only)', () => {
  it('icloud uses card_index only; another account uses card_index2 only', async () => {
    const s = await makeReal();
    await s.state.cardIndex2Apply('icloud', COL, [entry(`${COL}I.vcf`)], []);
    expect(await count(s, 'card_index')).toBe(1);
    expect(await count(s, 'card_index2')).toBe(0);
    await s.state.cardIndex2Apply('gmail', COL, [entry(`${COL}G.vcf`)], []);
    expect(await count(s, 'card_index')).toBe(1);
    expect(await sql(s, 'SELECT account, collection, href, etag, summary_json FROM card_index2')).toEqual([
      { account: 'gmail', collection: COL, href: `${COL}G.vcf`, etag: '"e1"', summary_json: '{"v":1}' },
    ]);
  });
});

// ----- review fixes: no sparse arrays, and a bound on the number of distinct accounts -----------------------------------

/** A sparse array of length 3 with a hole at index 1. */
const holeMiddle = <T,>(a: T, b: T): T[] => {
  const x: T[] = [];
  x[0] = a;
  x[2] = b;
  return x;
};
/** A sparse array of length 2 whose last index is a hole. */
const holeTrailing = <T,>(a: T): T[] => {
  const x: T[] = [a];
  x.length = 2;
  return x;
};
const rejection = (p: Promise<unknown>): Promise<unknown> => p.then(() => undefined, (e: unknown) => e);
const acct = (i: number): string => `acct-${String(i).padStart(2, '0')}`;

describeBoth('cardIndex2Apply rejects holes, undefined, null and array entries (schema v4)', (make) => {
  it('is an invalid argument in either array, for every account, and applies nothing', async () => {
    const { state } = await make();
    const keep = entry(`${COL}keep.vcf`);
    for (const account of ['gmail', 'icloud']) {
      await state.cardIndex2Apply(account, COL, [keep], []);
      const upsertCases: unknown[] = [
        holeMiddle(entry(`${COL}a.vcf`), entry(`${COL}b.vcf`)), holeTrailing(entry(`${COL}a.vcf`)), new Array<CardIndexEntry>(1),
        [undefined], [null], [entry(`${COL}a.vcf`), undefined], [entry(`${COL}a.vcf`), null], [[]], [[entry(`${COL}a.vcf`)]],
        [Object.assign([], { href: `${COL}a.vcf`, etag: '"e"', summaryJson: '{}' })],
      ];
      for (const ups of upsertCases) await expectInvalid(state.cardIndex2Apply(account, COL, ups as CardIndexEntry[], []));
      const deleteCases: unknown[] = [
        holeMiddle(`${COL}keep.vcf`, `${COL}b.vcf`), holeTrailing(`${COL}keep.vcf`), new Array<string>(1),
        [undefined], [null], [`${COL}keep.vcf`, undefined], [`${COL}keep.vcf`, null],
      ];
      for (const dels of deleteCases) await expectInvalid(state.cardIndex2Apply(account, COL, [], dels as string[]));
      // Both at once, and in another collection (which must not clear this one either).
      await expectInvalid(state.cardIndex2Apply(account, OTHER, holeTrailing(entry(`${OTHER}x.vcf`)), holeTrailing('x')));
      expect(await state.cardIndex2Get(account, COL)).toEqual([keep]);
    }
  });
});

describeBoth('card_index2 accepts at most 64 distinct accounts (schema v4)', (make) => {
  async function fill(state: BridgeStateApi, n: number): Promise<void> {
    for (let i = 0; i < n; i++) await state.cardIndex2Apply(acct(i), COL, [entry(`${COL}${i}.vcf`)], []);
  }

  it('64 accounts fit, a 65th is refused and writes nothing; icloud is not counted', async () => {
    const { state } = await make();
    await state.cardIndex2Apply('icloud', COL, [entry(`${COL}I.vcf`)], []);
    await fill(state, 64);
    const e = await rejection(state.cardIndex2Apply('acct-new', COL, [entry(`${COL}new.vcf`)], []));
    expect(e).toBeInstanceOf(Error);
    expect((e as Error).message).toMatch(/contact index store full/);
    expect(await state.cardIndex2Get('acct-new', COL)).toEqual([]);
    // A new account is refused even with no operations that would add a row (the check is on the account, not the rows).
    expect((await rejection(state.cardIndex2Apply('acct-new', COL, [], [`${COL}x.vcf`])) as Error).message).toMatch(/contact index store full/);
    // Accounts that hold rows keep working at the bound: more rows, and a switch of collection.
    await state.cardIndex2Apply(acct(0), COL, [entry(`${COL}more.vcf`)], []);
    expect(await state.cardIndex2Get(acct(0), COL)).toHaveLength(2);
    await state.cardIndex2Apply(acct(1), OTHER, [entry(`${OTHER}x.vcf`)], []);
    expect(await state.cardIndex2Get(acct(1), OTHER)).toEqual([entry(`${OTHER}x.vcf`)]);
    // icloud (legacy table) is unaffected by the bound.
    await state.cardIndex2Apply('icloud', COL, [entry(`${COL}I2.vcf`)], []);
    expect(await state.cardIndex2Get('icloud', COL)).toHaveLength(2);
    // The refusal is stable.
    expect((await rejection(state.cardIndex2Apply('acct-new', COL, [entry(`${COL}new.vcf`)], [])) as Error).message).toMatch(/contact index store full/);
  });

  it('exactly 64 fit even when icloud holds rows (63 others + the 64th)', async () => {
    const { state } = await make();
    await fill(state, 63);
    await state.cardIndex2Apply('icloud', COL, [entry(`${COL}I.vcf`)], []);
    await state.cardIndex2Apply(acct(63), COL, [entry(`${COL}63.vcf`)], []);
    expect(await state.cardIndex2Get(acct(63), COL)).toHaveLength(1);
  });

  it('an account whose rows were all deleted frees its place', async () => {
    const { state } = await make();
    await fill(state, 64);
    await state.cardIndex2Apply(acct(3), COL, [], [`${COL}3.vcf`]);
    await state.cardIndex2Apply('acct-new', COL, [entry(`${COL}new.vcf`)], []);
    expect(await state.cardIndex2Get('acct-new', COL)).toEqual([entry(`${COL}new.vcf`)]);
    // The place is taken again: the account that freed it is now the one refused, the others keep working.
    expect((await rejection(state.cardIndex2Apply(acct(3), COL, [entry(`${COL}3.vcf`)], [])) as Error).message).toMatch(/contact index store full/);
    await state.cardIndex2Apply('acct-new', COL, [entry(`${COL}new2.vcf`)], []);
    expect(await state.cardIndex2Get('acct-new', COL)).toHaveLength(2);
  });

  it('reading an empty account takes no place, and rows per account are not bounded by it', async () => {
    const { state } = await make();
    await fill(state, 64);
    for (let i = 0; i < 70; i++) await state.cardIndex2Get(`read-${i}`, COL);
    expect(await state.cardIndex2Get('read-0', COL)).toEqual([]);
    const many = Array.from({ length: 400 }, (_, i) => entry(`${COL}m${i}.vcf`));
    await state.cardIndex2Apply(acct(5), COL, many, []);
    await state.cardIndex2Apply(acct(5), COL, many.map((m) => ({ ...m, href: `${m.href}.2` })), []);
    expect(await state.cardIndex2Get(acct(5), COL)).toHaveLength(801);
    // A refused 65th does not disturb the others.
    expect((await rejection(state.cardIndex2Apply('acct-new', COL, [entry(`${COL}n.vcf`)], [])) as Error).message).toMatch(/contact index store full/);
  });
});

describe('the live cardIndexApply is unchanged by the stricter cardIndex2Apply (real object only)', () => {
  // The frozen D2 class (test/fixtures/bridge-state-d2.ts) and the current one run the same inputs on the same store;
  // every outcome (resolved, or the rejection's class and message) and every resulting card_index row must be equal.
  it('accepts and rejects exactly what the D2 cardIndexApply did', async () => {
    const s = await makeReal();
    const good = entry(`${COL}a.vcf`);
    const hole = <T,>(a: T): T[] => { const x: T[] = [a]; x.length = 2; return x; };
    const cases: [string, unknown, unknown][] = [
      ['plain', [good, entry(`${COL}b.vcf`)], [`${COL}a.vcf`]],
      ['empty', [], []],
      ['hole in deleteHrefs', [good], hole(`${COL}a.vcf`)],
      ['hole in upserts', hole(good), []],
      ['undefined delete', [good], [undefined]],
      ['null upsert', [null], []],
      ['array upsert', [[]], []],
      ['array upsert with fields', [Object.assign([], { href: `${COL}z.vcf`, etag: '"e"', summaryJson: '{}' })], []],
      ['bad etag', [{ ...good, etag: '' }], []],
      ['not arrays', 'x', []],
      ['too many operations', Array.from({ length: 501 }, (_, i) => entry(`${COL}${i}.vcf`)), []],
    ];
    const outcome = async (p: Promise<unknown>): Promise<string> =>
      p.then(() => 'resolved', (e: unknown) => `${(e as Error).constructor.name}: ${(e as Error).message}`);
    const results = await runInDurableObject(s.stub!, async (instance, st) => {
      const d2 = new BridgeStateD2(st, env as unknown as Env);
      const rows = (): unknown[] => st.storage.sql.exec('SELECT * FROM card_index ORDER BY collection, href').toArray();
      const out: { name: string; d2: [string, unknown[]]; live: [string, unknown[]] }[] = [];
      for (const [name, ups, dels] of cases) {
        const run = async (api: { cardIndexApply(c: string, u: CardIndexEntry[], d: string[]): Promise<void> }): Promise<[string, unknown[]]> => {
          st.storage.sql.exec('DELETE FROM card_index');
          st.storage.sql.exec(`INSERT INTO card_index (collection, href, etag, summary_json) VALUES (?, ?, '"old"', '{}')`, COL, `${COL}a.vcf`);
          const o = await outcome(api.cardIndexApply(COL, ups as CardIndexEntry[], dels as string[]));
          return [o, rows()];
        };
        out.push({ name, d2: await run(d2 as never), live: await run(instance) });
      }
      return out;
    });
    for (const r of results) expect(r.live, r.name).toEqual(r.d2);
    // And the cases that matter most really are the permissive ones the live method has always had.
    expect(results.find((r) => r.name === 'hole in deleteHrefs')!.live[0]).toBe('resolved');
    expect(results.find((r) => r.name === 'plain')!.live[0]).toBe('resolved');
    expect(results.find((r) => r.name === 'not arrays')!.live[0]).toMatch(/invalid argument upserts\/deleteHrefs/);
  });
});
