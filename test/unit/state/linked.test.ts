// Linked work mail accounts in the Durable Object (DESIGN §14.3): one row per provider, the refresh token only sealed,
// a fresh random linkId per link, and rotation that never resurrects or overwrites a newer link.
import { describe, expect, it } from 'vitest';
import { count, describeBoth, expectInvalid, makeReal, sql } from './helpers';

const SEALED = `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`;
const SEALED_2 = `s1.${'C'.repeat(16)}.${'D'.repeat(40)}`;

describeBoth('linked accounts (§14)', (make) => {
  it('is empty at first', async () => {
    const { state } = await make();
    expect(await state.linkedGet('m365')).toBeNull();
    expect(await state.linkedList()).toEqual([]);
  });

  it('links, reads back the sealed token, and lists without it', async () => {
    const { state, clock } = await make();
    const info = await state.linkedPut('m365', 'owner@work.example', SEALED);
    expect(info).toEqual({ provider: 'm365', address: 'owner@work.example', linkId: expect.stringMatching(/^[A-Za-z0-9_-]{22}$/), linkedAt: clock.now(), updatedAt: clock.now() });
    expect(await state.linkedGet('m365')).toEqual({ ...info, sealed: SEALED });
    expect(await state.linkedGet('gmail')).toBeNull();
    const list = await state.linkedList();
    expect(list).toEqual([info]);
    expect(JSON.stringify(list)).not.toContain(SEALED);
  });

  it('lists in provider order (m365, then gmail)', async () => {
    const { state } = await make();
    await state.linkedPut('gmail', 'owner@corp.example', SEALED);
    await state.linkedPut('m365', 'owner@work.example', SEALED);
    expect((await state.linkedList()).map((l) => l.provider)).toEqual(['m365', 'gmail']);
  });

  it('a re-link replaces the row and issues a new linkId', async () => {
    const { state, clock } = await make();
    const a = await state.linkedPut('gmail', 'owner@corp.example', SEALED);
    clock.advance(5000);
    const b = await state.linkedPut('gmail', 'owner@corp.example', SEALED_2);
    expect(b.linkId).not.toBe(a.linkId);
    expect(b.linkedAt).toBe(a.linkedAt + 5000);
    expect((await state.linkedGet('gmail'))?.sealed).toBe(SEALED_2);
    expect(await state.linkedList()).toHaveLength(1);
  });

  it('rotates the sealed token only while the same link is current', async () => {
    const { state, clock } = await make();
    const a = await state.linkedPut('m365', 'owner@work.example', SEALED);
    clock.advance(1000);
    expect(await state.linkedRotate('m365', a.linkId, SEALED_2)).toBe(true);
    const r = await state.linkedGet('m365');
    expect(r).toMatchObject({ sealed: SEALED_2, linkedAt: a.linkedAt, updatedAt: a.linkedAt + 1000, linkId: a.linkId });
    // A re-link wins over a refresh that started before it.
    const b = await state.linkedPut('m365', 'owner@work.example', SEALED);
    expect(await state.linkedRotate('m365', a.linkId, SEALED_2)).toBe(false);
    expect((await state.linkedGet('m365'))?.sealed).toBe(SEALED);
    // An unlink wins too: rotation never resurrects the row.
    expect(await state.linkedDelete('m365')).toBe(true);
    expect(await state.linkedRotate('m365', b.linkId, SEALED_2)).toBe(false);
    expect(await state.linkedGet('m365')).toBeNull();
  });

  it('unlink reports whether anything was linked', async () => {
    const { state } = await make();
    expect(await state.linkedDelete('gmail')).toBe(false);
    await state.linkedPut('gmail', 'owner@corp.example', SEALED);
    expect(await state.linkedDelete('gmail')).toBe(true);
    expect(await state.linkedDelete('gmail')).toBe(false);
  });

  it('refuses anything but a sealed value, a known provider, a bounded address and a well-formed linkId', async () => {
    const { state } = await make();
    for (const sealed of ['plain-refresh-token', '', 's1.short.x', `s2.${'A'.repeat(16)}.${'B'.repeat(40)}`, `s1.${'A'.repeat(16)}.${'B'.repeat(16385)}`]) {
      await expectInvalid(state.linkedPut('m365', 'owner@work.example', sealed));
    }
    await expectInvalid(state.linkedPut('icloud' as never, 'owner@work.example', SEALED));
    await expectInvalid(state.linkedGet('__proto__' as never));
    await expectInvalid(state.linkedDelete('' as never));
    await expectInvalid(state.linkedPut('m365', '', SEALED));
    await expectInvalid(state.linkedPut('m365', 'a'.repeat(255), SEALED));
    await expectInvalid(state.linkedRotate('m365', 'short', SEALED));
    await expectInvalid(state.linkedRotate('m365', 'A'.repeat(22), 'plain'));
    expect(await state.linkedList()).toEqual([]);
  });
});

describe('linked accounts in the real object', () => {
  it('stores only the sealed form, in its own table', async () => {
    const s = await makeReal();
    await s.state.linkedPut('m365', 'owner@work.example', SEALED);
    expect(await count(s, 'linked_accounts')).toBe(1);
    expect(await sql(s, 'SELECT provider, address, sealed FROM linked_accounts')).toEqual([
      { provider: 'm365', address: 'owner@work.example', sealed: SEALED },
    ]);
  });
});
