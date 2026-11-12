// Per-account OAuth links (schema v4 `links`, GATEWAY-DESIGN §8.6, §13.1): one row per account, the refresh token only
// sealed, a fresh random linkId per link, compare-and-swap rotation and deletion, never for the legacy alias `icloud`,
// and never touching the legacy `linked_accounts` table (SEC-112).
import { describe, expect, it } from 'vitest';
import type { LinkProvider } from '../../../src/core/state';
import { count, describeBoth, expectInvalid, makeFake, makeReal, sql } from './helpers';

const SEALED = `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`;
const SEALED_2 = `s1.${'C'.repeat(16)}.${'D'.repeat(40)}`;
const LINK_ID = /^[A-Za-z0-9_-]{22}$/;
const MAIL = ['https://graph.microsoft.com/Mail.Read', 'offline_access'];

describeBoth('per-account links (schema v4)', (make) => {
  it('is empty at first', async () => {
    const { state } = await make();
    expect(await state.linkGet('m365')).toBeNull();
    expect(await state.linkList()).toEqual([]);
  });

  it('links, reads back the sealed token, and lists without it', async () => {
    const { state, clock } = await make();
    const info = await state.linkPut('work', 'microsoft', 'owner@work.example', SEALED, MAIL);
    expect(info).toEqual({
      account: 'work', provider: 'microsoft', address: 'owner@work.example', linkId: expect.stringMatching(LINK_ID), scopes: MAIL,
      linkedAt: clock.now(), updatedAt: clock.now(),
    });
    expect(await state.linkGet('work')).toEqual({ ...info, sealed: SEALED });
    expect(await state.linkGet('gmail')).toBeNull();
    const list = await state.linkList();
    expect(list).toEqual([info]);
    expect(JSON.stringify(list)).not.toContain(SEALED);
    expect(list[0]).not.toHaveProperty('sealed');
  });

  it('stores the scopes sorted and de-duplicated', async () => {
    const { state } = await make();
    const info = await state.linkPut('gmail', 'google', 'owner@corp.example', SEALED,
      ['https://www.googleapis.com/auth/gmail.readonly', 'openid', 'email', 'openid', 'email']);
    expect(info.scopes).toEqual(['email', 'https://www.googleapis.com/auth/gmail.readonly', 'openid']);
    expect((await state.linkGet('gmail'))!.scopes).toEqual(info.scopes);
  });

  it('lists by account, sealed tokens never included', async () => {
    const { state } = await make();
    for (const a of ['zeta', 'alpha', 'm365', 'gmail-2', 'gmail']) await state.linkPut(a, 'google', `${a}@x.example`, SEALED_2, ['openid']);
    const list = await state.linkList();
    expect(list.map((l) => l.account)).toEqual(['alpha', 'gmail', 'gmail-2', 'm365', 'zeta']);
    expect(JSON.stringify(list)).not.toContain(SEALED_2);
  });

  it('a re-link replaces the row and issues a new linkId', async () => {
    const { state, clock } = await make();
    const a = await state.linkPut('gmail', 'google', 'owner@corp.example', SEALED, ['openid']);
    clock.advance(5000);
    const b = await state.linkPut('gmail', 'microsoft', 'other@corp.example', SEALED_2, ['email']);
    expect(b.linkId).not.toBe(a.linkId);
    expect(b).toMatchObject({ provider: 'microsoft', address: 'other@corp.example', scopes: ['email'], linkedAt: a.linkedAt + 5000 });
    expect((await state.linkGet('gmail'))?.sealed).toBe(SEALED_2);
    expect(await state.linkList()).toHaveLength(1);
  });

  it('rotates the sealed token only while the same link is current (compare-and-swap)', async () => {
    const { state, clock } = await make();
    const a = await state.linkPut('m365', 'microsoft', 'owner@work.example', SEALED, MAIL);
    clock.advance(1000);
    expect(await state.linkRotate('m365', a.linkId, SEALED_2)).toBe(true);
    expect(await state.linkGet('m365')).toMatchObject({ sealed: SEALED_2, linkedAt: a.linkedAt, updatedAt: a.linkedAt + 1000, linkId: a.linkId });
    // A re-link wins over a refresh that started before it.
    const b = await state.linkPut('m365', 'microsoft', 'owner@work.example', SEALED, MAIL);
    expect(await state.linkRotate('m365', a.linkId, SEALED_2)).toBe(false);
    expect((await state.linkGet('m365'))?.sealed).toBe(SEALED);
    // An unlink wins too: rotation never resurrects the row.
    expect(await state.linkDelete('m365')).toBe(true);
    expect(await state.linkRotate('m365', b.linkId, SEALED_2)).toBe(false);
    expect(await state.linkGet('m365')).toBeNull();
    // Another account's linkId never rotates this one.
    const c = await state.linkPut('gmail', 'google', 'x@y.example', SEALED, ['openid']);
    await state.linkPut('m365', 'microsoft', 'owner@work.example', SEALED, MAIL);
    expect(await state.linkRotate('m365', c.linkId, SEALED_2)).toBe(false);
  });

  it('deletes with a linkId only while that link is current, so a late refusal never deletes a newer re-link', async () => {
    const { state } = await make();
    expect(await state.linkDelete('gmail')).toBe(false);
    const a = await state.linkPut('gmail', 'google', 'owner@corp.example', SEALED, ['openid']);
    const b = await state.linkPut('gmail', 'google', 'owner@corp.example', SEALED_2, ['openid']);
    expect(await state.linkDelete('gmail', a.linkId)).toBe(false);
    expect((await state.linkGet('gmail'))?.linkId).toBe(b.linkId);
    expect(await state.linkDelete('gmail', b.linkId)).toBe(true);
    expect(await state.linkGet('gmail')).toBeNull();
    expect(await state.linkDelete('gmail', b.linkId)).toBe(false);
    await state.linkPut('gmail', 'google', 'owner@corp.example', SEALED, ['openid']);
    expect(await state.linkDelete('gmail')).toBe(true);
    expect(await state.linkDelete('gmail')).toBe(false);
  });

  it('refuses icloud (the legacy alias has no link) and every malformed argument, storing nothing', async () => {
    const { state } = await make();
    const ok = await state.linkPut('m365', 'microsoft', 'owner@work.example', SEALED, MAIL);
    await expectInvalid(state.linkPut('icloud', 'microsoft', 'owner@work.example', SEALED, MAIL));
    await expectInvalid(state.linkGet('icloud'));
    await expectInvalid(state.linkRotate('icloud', ok.linkId, SEALED));
    await expectInvalid(state.linkDelete('icloud'));
    for (const a of ['', 'M365', 'x', `a${'b'.repeat(31)}`, '1abc', 'a_b', 'm365 ', 5, null]) {
      await expectInvalid(state.linkPut(a as string, 'microsoft', 'owner@work.example', SEALED, MAIL));
      await expectInvalid(state.linkGet(a as string));
      await expectInvalid(state.linkDelete(a as string));
    }
    for (const p of ['m365', 'gmail', 'Microsoft', '', 'apple', 5]) {
      await expectInvalid(state.linkPut('gmail', p as LinkProvider, 'owner@corp.example', SEALED, ['openid']));
    }
    for (const sealed of ['plain-refresh-token', '', 's1.short.x', `s2.${'A'.repeat(16)}.${'B'.repeat(40)}`, `s1.${'A'.repeat(16)}.${'B'.repeat(16385)}`]) {
      await expectInvalid(state.linkPut('gmail', 'google', 'owner@corp.example', sealed, ['openid']));
      await expectInvalid(state.linkRotate('m365', ok.linkId, sealed));
    }
    await expectInvalid(state.linkPut('gmail', 'google', '', SEALED, ['openid']));
    await expectInvalid(state.linkPut('gmail', 'google', 'a'.repeat(255), SEALED, ['openid']));
    for (const scopes of [[], Array.from({ length: 33 }, (_, i) => `s${i}`), [''], ['a b'], ['x'.repeat(257)], ['café'], ['tab\t'], [5], 'openid', null]) {
      await expectInvalid(state.linkPut('gmail', 'google', 'owner@corp.example', SEALED, scopes as string[]));
    }
    for (const id of ['short', 'A'.repeat(23), `${'A'.repeat(21)}=`, 5]) {
      await expectInvalid(state.linkRotate('m365', id as string, SEALED_2));
      await expectInvalid(state.linkDelete('m365', id as string));
    }
    expect(await state.linkList()).toEqual([ok]);
    expect((await state.linkGet('m365'))?.sealed).toBe(SEALED);
  });

  it('accepts the maximum sizes: a 254-character address, 32 scopes of 256 printable characters', async () => {
    const { state } = await make();
    const scopes = Array.from({ length: 32 }, (_, i) => `${String.fromCharCode(0x21 + i)}${'~'.repeat(255)}`);
    const info = await state.linkPut('m365', 'microsoft', 'a'.repeat(254), SEALED, scopes);
    expect(info.scopes).toEqual([...scopes].sort());
    expect(info.address).toHaveLength(254);
  });

  it('never reads or writes the legacy linked_accounts', async () => {
    const { state } = await make();
    await state.linkedPut('m365', 'legacy@work.example', SEALED);
    expect(await state.linkGet('m365')).toBeNull();
    expect(await state.linkList()).toEqual([]);
    await state.linkPut('m365', 'microsoft', 'new@work.example', SEALED_2, MAIL);
    await state.linkDelete('m365');
    expect(await state.linkedGet('m365')).toMatchObject({ address: 'legacy@work.example', sealed: SEALED });
  });
});

describe('per-account links (real object only)', () => {
  it('stores only the sealed form, in its own table, with the scopes as sorted JSON', async () => {
    const s = await makeReal();
    await s.state.linkPut('m365', 'microsoft', 'owner@work.example', SEALED, ['offline_access', 'https://graph.microsoft.com/Mail.Read']);
    expect(await count(s, 'links')).toBe(1);
    expect(await count(s, 'linked_accounts')).toBe(0);
    expect(await sql(s, 'SELECT account, provider, address, sealed, scopes FROM links')).toEqual([
      { account: 'm365', provider: 'microsoft', address: 'owner@work.example', sealed: SEALED, scopes: JSON.stringify(MAIL) },
    ]);
  });

  it('keeps at most 64 links: a 65th account is refused, a re-link still fits', async () => {
    const s = await makeReal();
    await s.direct(async (api) => {
      for (let i = 0; i < 64; i++) await api.linkPut(`acct-${i}`, 'google', `a${i}@x.example`, SEALED, ['openid']);
    });
    const e: unknown = await s.state.linkPut('acct-new', 'google', 'n@x.example', SEALED, ['openid']).then(() => undefined, (err: unknown) => err);
    expect(String((e as Error).message)).toMatch(/link store full/);
    expect(await count(s, 'links')).toBe(64);
    expect((await s.state.linkPut('acct-3', 'google', 'again@x.example', SEALED_2, ['openid'])).address).toBe('again@x.example');
    expect(await count(s, 'links')).toBe(64);
  });
});

describe('per-account links (fake only)', () => {
  it('mirrors the 64-link bound', async () => {
    const s = makeFake();
    for (let i = 0; i < 64; i++) await s.state.linkPut(`acct-${i}`, 'google', `a${i}@x.example`, SEALED, ['openid']);
    const e: unknown = await s.state.linkPut('acct-new', 'google', 'n@x.example', SEALED, ['openid']).then(() => undefined, (err: unknown) => err);
    expect(String((e as Error).message)).toMatch(/link store full/);
    expect(await s.state.linkPut('acct-3', 'google', 'again@x.example', SEALED, ['openid'])).toMatchObject({ account: 'acct-3' });
  });
});
