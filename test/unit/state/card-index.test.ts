// Contact summary index (§9.8): one collection at a time (others are deleted on read or apply);
// ≤ 500 operations per apply; atomic: an invalid element applies nothing.
import { expect, it } from 'vitest';
import type { CardIndexEntry } from '../../../src/core/state';
import { describeBoth, expectInvalid } from './helpers';

const COL = '/123/carddavhome/card/';
const entry = (href: string, etag = '"e1"', summaryJson = '{"v":1}'): CardIndexEntry => ({ href, etag, summaryJson });

describeBoth('card index', (make) => {
  it('applies upserts and deletes and returns entries sorted by href', async () => {
    const { state } = await make();
    expect(await state.cardIndexGet(COL)).toEqual([]);
    await state.cardIndexApply(COL, [entry(`${COL}B.vcf`), entry(`${COL}A.vcf`), entry(`${COL}C.vcf`)], []);
    expect((await state.cardIndexGet(COL)).map((e) => e.href)).toEqual([`${COL}A.vcf`, `${COL}B.vcf`, `${COL}C.vcf`]);
    await state.cardIndexApply(COL, [entry(`${COL}A.vcf`, '"e2"', '{"v":1,"fn":"x"}')], [`${COL}B.vcf`, `${COL}missing.vcf`]);
    expect(await state.cardIndexGet(COL)).toEqual([entry(`${COL}A.vcf`, '"e2"', '{"v":1,"fn":"x"}'), entry(`${COL}C.vcf`)]);
  });

  it('deletes before upserting within one apply', async () => {
    const { state } = await make();
    await state.cardIndexApply(COL, [entry(`${COL}A.vcf`, '"new"')], [`${COL}A.vcf`]);
    expect(await state.cardIndexGet(COL)).toEqual([entry(`${COL}A.vcf`, '"new"')]);
  });

  it('sorts by UTF-16 code units like the fake', async () => {
    const { state } = await make();
    const hrefs = [`${COL}\u{1F600}.vcf`, `${COL}Ａ.vcf`, `${COL}a.vcf`];
    await state.cardIndexApply(COL, hrefs.map((h) => entry(h)), []);
    expect((await state.cardIndexGet(COL)).map((e) => e.href)).toEqual([...hrefs].sort());
  });

  it('entries stored for another collection are deleted on read', async () => {
    const { state } = await make();
    await state.cardIndexApply(COL, [entry(`${COL}A.vcf`)], []);
    expect(await state.cardIndexGet('/999/carddavhome/card/')).toEqual([]);
    expect(await state.cardIndexGet(COL)).toEqual([]);
  });

  it('applying to another collection drops the old one', async () => {
    const { state } = await make();
    await state.cardIndexApply(COL, [entry(`${COL}A.vcf`)], []);
    await state.cardIndexApply('/999/card/', [entry('/999/card/X.vcf')], []);
    expect(await state.cardIndexGet('/999/card/')).toEqual([entry('/999/card/X.vcf')]);
    expect(await state.cardIndexGet(COL)).toEqual([]);
  });

  it('accepts 500 operations and the maximum sizes', async () => {
    const { state } = await make();
    const ups = Array.from({ length: 499 }, (_, i) => entry(`${COL}${String(i).padStart(3, '0')}.vcf`));
    await state.cardIndexApply(COL, ups, [`${COL}gone.vcf`]);
    expect(await state.cardIndexGet(COL)).toHaveLength(499);
    const href = `${COL}${'h'.repeat(2048 - COL.length)}`;
    await state.cardIndexApply(COL, [entry(href, 'e'.repeat(512), 's'.repeat(65_536))], []);
    expect((await state.cardIndexGet(COL)).find((e) => e.href === href)).toEqual(entry(href, 'e'.repeat(512), 's'.repeat(65_536)));
  });

  it('validates arguments and applies nothing on a violation', async () => {
    const { state } = await make();
    await state.cardIndexApply(COL, [entry(`${COL}keep.vcf`)], []);
    await expectInvalid(state.cardIndexApply(COL, Array.from({ length: 501 }, (_, i) => entry(`${COL}${i}.vcf`)), []));
    await expectInvalid(state.cardIndexApply(COL, Array.from({ length: 300 }, (_, i) => entry(`${COL}${i}.vcf`)),
      Array.from({ length: 201 }, (_, i) => `${COL}d${i}.vcf`)));
    await expectInvalid(state.cardIndexApply(COL, [entry(`${COL}ok.vcf`), entry('h'.repeat(2049))], []));
    await expectInvalid(state.cardIndexApply(COL, [entry(`${COL}ok.vcf`, '')], []));
    await expectInvalid(state.cardIndexApply(COL, [entry(`${COL}ok.vcf`, 'e'.repeat(513))], []));
    await expectInvalid(state.cardIndexApply(COL, [entry(`${COL}ok.vcf`, '"e"', 's'.repeat(65_537))], []));
    await expectInvalid(state.cardIndexApply(COL, [entry(`${COL}ok.vcf`, '"e"', '')], []));
    await expectInvalid(state.cardIndexApply(COL, [null as unknown as CardIndexEntry], []));
    await expectInvalid(state.cardIndexApply(COL, [], [`${COL}keep.vcf`, '']));
    await expectInvalid(state.cardIndexApply(COL, 'x' as unknown as CardIndexEntry[], []));
    await expectInvalid(state.cardIndexApply('', [], []));
    await expectInvalid(state.cardIndexApply('c'.repeat(2049), [], []));
    await expectInvalid(state.cardIndexGet(''));
    expect(await state.cardIndexGet(COL)).toEqual([entry(`${COL}keep.vcf`)]);
  });
});
