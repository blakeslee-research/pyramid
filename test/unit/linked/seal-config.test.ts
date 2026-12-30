// Sealing of stored refresh tokens (DESIGN §14.3) and the linked ids and cursors (DESIGN §14.1). S2: the linked
// configuration moved from deployment variables to the panel (its tests: test/unit/config/overlay.test.ts), and the
// OAuth details are per panel app (test/unit/gateway/oauth/providers.test.ts); the link3 form is pinned in
// test/unit/gateway/oauth/seal.test.ts.
import { describe, expect, it } from 'vitest';
import { ID_PATTERNS, cursorKindOf, decodeCursor, decodeGmailMessageId, decodeM365MessageId, encodeCursor, encodeGmailMessageId, encodeM365MessageId, messageAccount } from '../../../src/core/ids';
import { BridgeError } from '../../../src/core/errors';
import { linkBindingFor, linkMac, openLink, openToken, sealLink, sealToken, type SealBinding } from '../../../src/gateway/oauth/seal';
import { G_ADDRESS as GMAIL_ADDRESS, G_APP, LINK_KEY, MS_ADDRESS as M365_ADDRESS } from '../gateway/oauth/helpers';
import { testEnv } from '../../fakes/test-deps';

const M: SealBinding = { account: 'm365', provider: 'microsoft', address: M365_ADDRESS };
const G: SealBinding = { account: 'gmail', provider: 'google', address: GMAIL_ADDRESS };
const LINKED_ENV = { LINKED_TOKEN_KEY: LINK_KEY };

describe('sealToken / openToken', () => {
  const env = testEnv({ ...LINKED_ENV });

  it('round-trips, and the sealed form reveals nothing of the token', async () => {
    const token = '0.AXoA-refresh-token-value_with.chars~';
    const sealed = await sealToken(env, M, token);
    expect(sealed).toMatch(/^s1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{24,}$/);
    expect(sealed).not.toContain('refresh');
    expect(await openToken(env, M, sealed)).toBe(token);
    // A fresh IV every time.
    expect(await sealToken(env, M, token)).not.toBe(sealed);
  });

  it('opens only for the binding (account, provider, address) it was sealed for, and only under the same key', async () => {
    const sealed = await sealToken(env, G, 'gmail-refresh-token');
    expect(await openToken(env, { ...G, provider: 'microsoft' }, sealed)).toBeNull();
    expect(await openToken(env, { ...G, address: 'other@corp.example' }, sealed)).toBeNull();
    expect(await openToken(testEnv({ ...LINKED_ENV, LINKED_TOKEN_KEY: `${LINK_KEY}-rotated` }), G, sealed)).toBeNull();
    expect(await openToken(testEnv({ ...LINKED_ENV, LINKED_TOKEN_KEY: undefined }), G, sealed)).toBeNull();
    const parts = sealed.split('.');
    const flipped = `${parts[0]}.${parts[1]}.${parts[2]!.slice(0, -2)}${parts[2]!.endsWith('AA') ? 'BA' : 'AA'}`;
    expect(await openToken(env, G, flipped)).toBeNull();
    expect(await openToken(env, G, 'garbage')).toBeNull();
  });

  it('refuses to seal without a strong key, or a token that is not a printable string', async () => {
    await expect(sealToken(testEnv({ ...LINKED_ENV, LINKED_TOKEN_KEY: 'short' }), M, 'refresh-1234')).rejects.toThrow();
    await expect(sealToken(env, M, 'has space in it')).rejects.toThrow();
    await expect(sealToken(env, M, '')).rejects.toThrow();
  });

  it('linkMac is deterministic per key and null without a key', async () => {
    const a = await linkMac(env, 'x');
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(await linkMac(env, 'x')).toBe(a);
    expect(await linkMac(env, 'y')).not.toBe(a);
    expect(await linkMac(testEnv({ ...LINKED_ENV, LINKED_TOKEN_KEY: undefined }), 'x')).toBeNull();
  });
});

describe('sealLink / openLink (link3)', () => {
  const env = testEnv({ ...LINKED_ENV });

  it('round-trips the pin and the refresh token, and the sealed form reveals neither', async () => {
    const b = await linkBindingFor('work-g', G_APP);
    const sealed = await sealLink(env, b, { pin: 'g:109876543210987654321', refreshToken: '1//0g-refresh-token_value.chars~' });
    expect(sealed).not.toContain('refresh');
    expect(sealed).not.toContain('109876543210987654321');
    expect(await openLink(env, b, sealed)).toEqual({ pin: 'g:109876543210987654321', refreshToken: '1//0g-refresh-token_value.chars~' });
    expect(await sealLink(env, b, { pin: 'g:109876543210987654321', refreshToken: '1//0g-refresh-token_value.chars~' })).not.toBe(sealed);
  });
});

describe('linked ids and cursors', () => {
  it('message ids carry their account and round-trip', () => {
    const graphId = 'AAMkAGI2TG93AAA=/x+y_z-';
    const mo = encodeM365MessageId(graphId);
    expect(mo).toMatch(ID_PATTERNS.m365Message);
    expect(decodeM365MessageId(mo)).toBe(graphId);
    expect(messageAccount(mo)).toBe('m365');
    const mg = encodeGmailMessageId('18c2f0a1b2c3d4e5');
    expect(mg).toBe('mg1.18c2f0a1b2c3d4e5');
    expect(decodeGmailMessageId(mg)).toBe('18c2f0a1b2c3d4e5');
    expect(messageAccount(mg)).toBe('gmail');
    expect(messageAccount('m1.SU5CT1g.1700000000.42')).toBe('icloud');
    for (const bad of ['mo1.', 'mo1.short', 'mg1.XYZ', 'mg1.', 'mx1.abcdefgh', '', 42]) expect(messageAccount(bad), String(bad)).toBeNull();
  });

  it('decoding re-validates (an id smuggling spaces or controls into a Graph path is invalid)', () => {
    const smuggled = `mo1.${btoa('id with space').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_')}`;
    expect(() => decodeM365MessageId(smuggled)).toThrow(BridgeError);
    expect(() => encodeM365MessageId('has\nnewline')).toThrow(BridgeError);
    expect(() => encodeGmailMessageId('../../x')).toThrow(BridgeError);
  });

  it('graph and gmail cursors validate their fields and route by kind', async () => {
    const c = encodeCursor({ k: 'graph', q: '0123456789abcdef', f: 'wk:inbox', t: 'st:abc%3D' });
    expect(cursorKindOf(c)).toBe('graph');
    expect(decodeCursor(c, 'graph', '0123456789abcdef')).toMatchObject({ f: 'wk:inbox', t: 'st:abc%3D' });
    expect(() => decodeCursor(c, 'gmail', '0123456789abcdef')).toThrow(BridgeError);
    const bad = encodeCursor({ k: 'gmail', q: '0123456789abcdef', f: 'INBOX', t: 'has space' });
    expect(() => decodeCursor(bad, 'gmail', '0123456789abcdef')).toThrow(BridgeError);
    expect(cursorKindOf('p1.garbage!')).toBeNull();
  });
});
