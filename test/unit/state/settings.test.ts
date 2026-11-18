// The settings document (schema v6 `settings_revs`, Run 2 deploy S1a; no caller until S1b): one row per revision, a
// compare-and-set on the head revision, the newest 200 kept, an unchanged short-circuit by revision, and argument bounds
// (the document is JSON text of an object of at most 1,048,576 UTF-8 bytes and is never interpreted; the summary is 1..1,024
// printable characters; an undo names a revision still kept). Every case runs against the real object and the fake.
import { describe, expect, it } from 'vitest';
import type { BridgeStateApi } from '../../../src/core/state';
import { count, describeBoth, expectInvalid, makeReal, sql } from './helpers';

const DOC = '{"v":1,"sections":{}}';
const DOC_2 = '{"v":1,"sections":{"policy":{"minReader":1,"items":{"outboundAllowlist":[]}}}}';
const MAX_DOC = 1_048_576;
/** A document of exactly `bytes` UTF-8 bytes made of `unit` (ASCII or a two-byte character) inside {"a":"…"}. */
function docOf(bytes: number, unit = 'x'): string {
  const unitBytes = new TextEncoder().encode(unit).byteLength;
  const body = bytes - 8;   // {"a":""} is 8 bytes
  if (body % unitBytes !== 0) throw new Error('docOf: uneven');
  return `{"a":"${unit.repeat(body / unitBytes)}"}`;
}
const E_ACUTE = String.fromCharCode(0xe9);   // two UTF-8 bytes, one code unit

/** Applies `n` revisions in a row from the current head (through the instance itself on the real object: no RPC hop). */
async function applyMany(direct: <R>(fn: (api: BridgeStateApi) => Promise<R>) => Promise<R>, n: number, from: number): Promise<void> {
  await direct(async (api) => {
    for (let i = 0; i < n; i++) {
      const r = await api.settingsApply(from + i, `{"n":${from + i + 1}}`, `change ${from + i + 1}`, null);
      if (!r.ok) throw new Error(`applyMany: conflict at ${from + i}`);
    }
  });
}

describeBoth('settings document (schema v6)', (make) => {
  it('is empty at first: head rev 0 with an empty document, no history, no revision', async () => {
    const { state } = await make();
    expect(await state.settingsGet(-1)).toEqual({ rev: 0, at: 0, doc: '' });
    expect(await state.settingsGet(0)).toEqual({ rev: 0, unchanged: true });
    expect(await state.settingsGet(7)).toEqual({ rev: 0, at: 0, doc: '' });
    expect(await state.settingsHistory(200, null)).toEqual([]);
    expect(await state.settingsRevision(0)).toBeNull();
    expect(await state.settingsRevision(1)).toBeNull();
  });

  it('applies revision 1 on an empty head and reads it back; the head short-circuits when the caller already has it', async () => {
    const { state, clock } = await make();
    expect(await state.settingsApply(0, DOC, 'first settings', null)).toEqual({ ok: true, rev: 1, at: clock.now() });
    const at1 = clock.now();
    expect(await state.settingsGet(-1)).toEqual({ rev: 1, at: at1, doc: DOC });
    expect(await state.settingsGet(0)).toEqual({ rev: 1, at: at1, doc: DOC });
    // Unchanged: only the rev, and no document.
    const same = await state.settingsGet(1);
    expect(same).toEqual({ rev: 1, unchanged: true });
    expect(same).not.toHaveProperty('doc');
    // A caller AHEAD of the head (a later rev it cannot have seen here) gets the head, not "unchanged".
    expect(await state.settingsGet(2)).toEqual({ rev: 1, at: at1, doc: DOC });
    clock.advance(1000);
    expect(await state.settingsApply(1, DOC_2, 'second', null)).toEqual({ ok: true, rev: 2, at: at1 + 1000 });
    expect(await state.settingsGet(1)).toEqual({ rev: 2, at: at1 + 1000, doc: DOC_2 });
    expect(await state.settingsRevision(1)).toEqual({ rev: 1, at: at1, doc: DOC, summary: 'first settings', undoOf: null });
    expect(await state.settingsRevision(2)).toEqual({ rev: 2, at: at1 + 1000, doc: DOC_2, summary: 'second', undoOf: null });
  });

  it('compare-and-set: a stale or future expectRev returns the head and writes nothing', async () => {
    const { state } = await make();
    expect(await state.settingsApply(0, DOC, 'a', null)).toMatchObject({ ok: true, rev: 1 });
    expect(await state.settingsApply(0, DOC_2, 'stale', null)).toEqual({ ok: false, rev: 1 });
    expect(await state.settingsApply(5, DOC_2, 'future', null)).toEqual({ ok: false, rev: 1 });
    expect(await state.settingsHistory(200, null)).toHaveLength(1);
    expect((await state.settingsGet(-1) as { doc: string }).doc).toBe(DOC);
    // Two writers that read the same head: exactly one wins.
    const [x, y] = await Promise.all([state.settingsApply(1, DOC_2, 'x', null), state.settingsApply(1, DOC, 'y', null)]);
    expect([x.ok, y.ok].filter(Boolean)).toHaveLength(1);
    expect(x.ok ? y : x).toEqual({ ok: false, rev: 2 });
    expect(await state.settingsHistory(200, null)).toHaveLength(2);
  });

  it('undoOf must name a kept revision; the conflict is reported before a bad undoOf', async () => {
    const { state } = await make();
    await state.settingsApply(0, DOC, 'a', null);
    await state.settingsApply(1, DOC_2, 'b', null);
    expect(await state.settingsApply(2, DOC, 'undo b', 2)).toMatchObject({ ok: true, rev: 3 });
    expect(await state.settingsRevision(3)).toMatchObject({ undoOf: 2, doc: DOC, summary: 'undo b' });
    // An undo of an undo is an ordinary revision too.
    expect(await state.settingsApply(3, DOC_2, 'redo b', 3)).toMatchObject({ ok: true, rev: 4 });
    // A revision that does not exist (yet) is an invalid argument, and nothing is written.
    await expectInvalid(state.settingsApply(4, DOC, 'undo nothing', 5));
    await expectInvalid(state.settingsApply(4, DOC, 'undo nothing', 99));
    expect((await state.settingsGet(-1)).rev).toBe(4);
    // A stale caller sees the conflict, whatever its undoOf.
    expect(await state.settingsApply(1, DOC, 'stale undo', 99)).toEqual({ ok: false, rev: 4 });
    for (const bad of [0, -1, 1.5, Number.NaN, '1', undefined]) {
      await expectInvalid(state.settingsApply(4, DOC, 'bad undo', bad as unknown as number));
    }
    expect((await state.settingsGet(-1)).rev).toBe(4);
  });

  it('the document must be JSON text of an object: arrays, scalars, null, malformed or trailing text are refused', async () => {
    const { state } = await make();
    for (const bad of ['[]', '[{}]', 'null', '1', '"x"', 'true', '', ' ', '{', '{"a":1} x', '{"a":1}{}', "{'a':1}", '{a:1}']) {
      await expectInvalid(state.settingsApply(0, bad, 'bad doc', null));
    }
    for (const bad of [null, undefined, 1, {}, ['{}']]) {
      await expectInvalid(state.settingsApply(0, bad as unknown as string, 'bad doc', null));
    }
    // A lone surrogate is refused (the stored text would not round-trip), a paired one is fine.
    await expectInvalid(state.settingsApply(0, `{"a":"${String.fromCharCode(0xd800)}"}`, 'lone', null));
    expect(await state.settingsGet(-1)).toEqual({ rev: 0, at: 0, doc: '' });
    expect(await state.settingsApply(0, `{"a":"${String.fromCodePoint(0x1f600)}"}`, 'paired', null)).toMatchObject({ ok: true, rev: 1 });
    // Whitespace and any keys are accepted and stored byte for byte: the object never interprets the document.
    const odd = ' {"__proto__":{"x":1},"constructor":null,"v":999,"unknown":[1,2,{}]} ';
    expect(await state.settingsApply(1, odd, 'odd', null)).toMatchObject({ ok: true, rev: 2 });
    expect(await state.settingsRevision(2)).toMatchObject({ doc: odd });
    expect(await state.settingsApply(2, '{}', 'empty object', null)).toMatchObject({ ok: true, rev: 3 });
  });

  it('the document is bounded by UTF-8 bytes (1,048,576), not code units', async () => {
    const { state } = await make();
    expect(docOf(MAX_DOC)).toHaveLength(MAX_DOC);
    expect(await state.settingsApply(0, docOf(MAX_DOC), 'max ascii', null)).toMatchObject({ ok: true, rev: 1 });
    await expectInvalid(state.settingsApply(1, docOf(MAX_DOC + 1), 'one byte over', null));
    // Two-byte characters: under the limit in code units, over it in bytes.
    const twoByteMax = docOf(MAX_DOC, E_ACUTE);
    expect(twoByteMax.length).toBeLessThan(MAX_DOC);
    expect(await state.settingsApply(1, twoByteMax, 'max two-byte', null)).toMatchObject({ ok: true, rev: 2 });
    await expectInvalid(state.settingsApply(2, docOf(MAX_DOC + 2, E_ACUTE), 'two bytes over', null));
    expect((await state.settingsHistory(1, null))[0]).toMatchObject({ rev: 2, bytes: MAX_DOC });
  });

  it('the summary is 1..1,024 printable characters', async () => {
    const { state } = await make();
    let head = 0;
    const ok = async (summary: string): Promise<void> => {
      expect(await state.settingsApply(head, DOC, summary, null), JSON.stringify(summary)).toMatchObject({ ok: true, rev: head + 1 });
      head++;
    };
    await ok('x');
    await ok('y'.repeat(1_024));
    await ok('Allowlist: +1 address; daily caps (send 20 -> 10)');
    await ok(`Z${String.fromCharCode(0xfc)}rich ${String.fromCodePoint(0x1f600)} tab-free`);
    const unprintable = [0x00, 0x09, 0x0a, 0x0d, 0x1b, 0x7f, 0x85, 0x200b, 0x200e, 0x202e, 0x2066, 0xfeff, 0x2028, 0x2029, 0xd800, 0xdc00];
    for (const c of unprintable) await expectInvalid(state.settingsApply(head, DOC, `a${String.fromCharCode(c)}b`, null));
    for (const bad of ['', 'y'.repeat(1_025), null, undefined, 5, ['x']]) {
      await expectInvalid(state.settingsApply(head, DOC, bad as unknown as string, null));
    }
    expect((await state.settingsGet(-1)).rev).toBe(head);
  });

  it('numeric arguments: integers within bounds only', async () => {
    const { state } = await make();
    for (const bad of [-2, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1, '0', null, undefined]) {
      await expectInvalid(state.settingsGet(bad as unknown as number));
    }
    for (const bad of [-1, 0.5, Number.NaN, '0', null]) await expectInvalid(state.settingsApply(bad as unknown as number, DOC, 's', null));
    for (const bad of [0, -1, 201, 1.5, Number.NaN, '10', null]) await expectInvalid(state.settingsHistory(bad as unknown as number, null));
    for (const bad of [-1, 1.5, Number.NaN, '3', undefined]) await expectInvalid(state.settingsHistory(10, bad as unknown as number));
    for (const bad of [-1, 1.5, Number.NaN, '1', null, undefined]) await expectInvalid(state.settingsRevision(bad as unknown as number));
    expect(await state.settingsHistory(200, 0)).toEqual([]);
    expect(await state.settingsHistory(1, Number.MAX_SAFE_INTEGER)).toEqual([]);
  });

  it('history pages newest first, without documents, with the document size in UTF-8 bytes', async () => {
    const { state, clock } = await make();
    const docs = [DOC, DOC_2, `{"name":"${E_ACUTE}${E_ACUTE}"}`, '{}', DOC];
    const ats: number[] = [];
    for (let i = 0; i < docs.length; i++) {
      clock.advance(1000);
      ats.push(clock.now());
      await state.settingsApply(i, docs[i]!, `change ${i + 1}`, i === 3 ? 2 : null);
    }
    const bytes = (d: string): number => new TextEncoder().encode(d).byteLength;
    const all = await state.settingsHistory(200, null);
    expect(all).toEqual([5, 4, 3, 2, 1].map((rev) => ({
      rev, at: ats[rev - 1], summary: `change ${rev}`, undoOf: rev === 4 ? 2 : null, bytes: bytes(docs[rev - 1]!),
    })));
    expect(all[2]!.bytes).toBe(docs[2]!.length + 2);   // the two-byte characters count twice
    for (const e of all) expect(e).not.toHaveProperty('doc');
    expect((await state.settingsHistory(2, null)).map((e) => e.rev)).toEqual([5, 4]);
    expect((await state.settingsHistory(2, 4)).map((e) => e.rev)).toEqual([3, 2]);
    expect((await state.settingsHistory(2, 2)).map((e) => e.rev)).toEqual([1]);
    expect(await state.settingsHistory(2, 1)).toEqual([]);
    expect((await state.settingsHistory(200, 99)).map((e) => e.rev)).toEqual([5, 4, 3, 2, 1]);
  });

  it('keeps the newest 200 revisions: older ones are evicted by the apply that passes the bound, undo of an evicted one is refused', async () => {
    const s = await make();
    await applyMany(s.direct, 200, 0);
    expect(await s.state.settingsRevision(1)).not.toBeNull();
    expect(await s.state.settingsHistory(200, null)).toHaveLength(200);
    await applyMany(s.direct, 5, 200);
    const all = await s.state.settingsHistory(200, null);
    expect(all).toHaveLength(200);
    expect(all[0]!.rev).toBe(205);
    expect(all.at(-1)!.rev).toBe(6);
    for (const rev of [1, 5]) expect(await s.state.settingsRevision(rev)).toBeNull();
    expect(await s.state.settingsRevision(6)).toMatchObject({ rev: 6, doc: '{"n":6}', summary: 'change 6' });
    expect(await s.state.settingsHistory(200, 6)).toEqual([]);
    await expectInvalid(s.state.settingsApply(205, DOC, 'undo evicted', 5));
    expect(await s.state.settingsApply(205, DOC, 'undo oldest kept', 6)).toMatchObject({ ok: true, rev: 206 });
    expect((await s.state.settingsHistory(200, null)).at(-1)!.rev).toBe(7);
    // Revision numbers keep counting up: an eviction never makes a number available again.
    expect(await s.state.settingsGet(205)).toMatchObject({ rev: 206 });
  });
});

describe('settings document: storage (real object)', () => {
  it('stores exactly one row per revision with the summary, the undo link and the document as given', async () => {
    const s = await makeReal();
    await s.state.settingsApply(0, DOC, 'first', null);
    s.clock.advance(60_000);
    await s.state.settingsApply(1, DOC_2, 'undo-ish', 1);
    expect(await sql(s, 'SELECT rev, at, doc, summary, undo_of FROM settings_revs ORDER BY rev')).toEqual([
      { rev: 1, at: s.clock.now() - 60_000, doc: DOC, summary: 'first', undo_of: null },
      { rev: 2, at: s.clock.now(), doc: DOC_2, summary: 'undo-ish', undo_of: 1 },
    ]);
  });

  it('a refused apply (conflict, bad argument, bad undo) leaves the table untouched', async () => {
    const s = await makeReal();
    await s.state.settingsApply(0, DOC, 'first', null);
    const before = await sql(s, 'SELECT * FROM settings_revs ORDER BY rev');
    expect(await s.state.settingsApply(0, DOC_2, 'stale', null)).toEqual({ ok: false, rev: 1 });
    await expectInvalid(s.state.settingsApply(1, '[]', 'array', null));
    await expectInvalid(s.state.settingsApply(1, DOC_2, 'missing undo', 42));
    expect(await sql(s, 'SELECT * FROM settings_revs ORDER BY rev')).toEqual(before);
  });

  it('the bound is 200 rows on disk after more than 200 applies', async () => {
    const s = await makeReal();
    await applyMany(s.direct, 230, 0);
    expect(await count(s, 'settings_revs')).toBe(200);
    expect(await sql(s, 'SELECT min(rev) AS lo, max(rev) AS hi FROM settings_revs')).toEqual([{ lo: 31, hi: 230 }]);
  });
});
