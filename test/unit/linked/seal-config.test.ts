// Sealing of stored refresh tokens and the linked-account configuration (DESIGN §14.1, §14.3).
import { describe, expect, it } from 'vitest';
import { FAMILIES, isLinkable, parseConfig } from '../../../src/core/config';
import { ID_PATTERNS, cursorKindOf, decodeCursor, decodeGmailMessageId, decodeM365MessageId, encodeCursor, encodeGmailMessageId, encodeM365MessageId, messageAccount } from '../../../src/core/ids';
import { BridgeError } from '../../../src/core/errors';
import { linkMac, openToken, sealToken, type SealBinding } from '../../../src/gateway/oauth/seal';
import { checkScopes, authorizeUrl } from '../../../src/gateway/oauth/providers';
import { GMAIL_ADDRESS, GMAIL_CLIENT, LINK_KEY, LINKED_ENV, M365_ADDRESS, M365_CLIENT, M365_TENANT } from '../../fakes/fake-linked';
import { testConfig, testEnv } from '../../fakes/test-deps';

const M: SealBinding = { account: 'm365', provider: 'microsoft', address: M365_ADDRESS };
const G: SealBinding = { account: 'gmail', provider: 'google', address: GMAIL_ADDRESS };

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

describe('linked configuration', () => {
  it('nothing configured: both providers null, no problems, families off', () => {
    const cfg = testConfig();
    expect(cfg.linked).toEqual({ m365: null, gmail: null, hasKey: false });
    expect(cfg.problems.filter((p) => p.startsWith('m365') || p.startsWith('gmail') || p.startsWith('linked'))).toEqual([]);
    expect(cfg.effective['m365.mail.read']).toBe(false);
    expect(cfg.effective['gmail.mail.read']).toBe(false);
  });

  it('fully configured: both effective, iCloud unaffected', () => {
    const cfg = testConfig({ ...LINKED_ENV });
    expect(cfg.linked.m365).toEqual({ address: M365_ADDRESS, tenant: M365_TENANT, clientId: M365_CLIENT, hasSecret: true });
    expect(cfg.linked.gmail).toEqual({ address: GMAIL_ADDRESS, clientId: GMAIL_CLIENT, hasSecret: true });
    expect(cfg.problems).toEqual([]);
    for (const f of FAMILIES) expect(cfg.effective[f], f).toBe(true);
  });

  it('linked families do not depend on the Apple password, and iCloud families do not depend on linked config', () => {
    const cfg = testConfig({ ...LINKED_ENV, APPLE_APP_PASSWORD: undefined });
    expect(cfg.effective['mail.read']).toBe(false);
    expect(cfg.effective['m365.mail.read']).toBe(true);
    expect(cfg.effective['gmail.mail.read']).toBe(true);
  });

  it('switch off: configured and linkable, but not effective', () => {
    const cfg = testConfig({ ...LINKED_ENV, CAP_M365_MAIL_READ: 'false' });
    expect(isLinkable(cfg, 'm365')).toBe(true);
    expect(cfg.effective['m365.mail.read']).toBe(false);
  });

  it('a missing secret or key fails closed with a problem code', () => {
    const a = testConfig({ ...LINKED_ENV, M365_CLIENT_SECRET: '' });
    expect(a.problems).toContain('m365_client_secret_missing');
    expect(a.effective['m365.mail.read']).toBe(false);
    expect(isLinkable(a, 'm365')).toBe(false);
    expect(a.effective['gmail.mail.read']).toBe(true);
    const b = testConfig({ ...LINKED_ENV, LINKED_TOKEN_KEY: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' });
    expect(b.problems).toContain('linked_token_key_missing');
    expect(b.effective['m365.mail.read']).toBe(false);
    expect(b.effective['gmail.mail.read']).toBe(false);
  });

  it('refuses shared authorities, malformed tenants, client ids and addresses', () => {
    for (const over of [
      { M365_TENANT_ID: 'common' }, { M365_TENANT_ID: 'organizations' }, { M365_TENANT_ID: 'consumers' }, { M365_TENANT_ID: 'not a tenant' },
      { M365_CLIENT_ID: 'not-a-guid' }, { M365_MAIL_ADDRESS: 'nobody' }, { M365_MAIL_ADDRESS: undefined },
    ]) {
      const cfg = testConfig({ ...LINKED_ENV, ...over });
      expect(cfg.linked.m365, JSON.stringify(over)).toBeNull();
      expect(cfg.problems).toContain('m365_config_invalid');
      expect(cfg.effective['m365.mail.read']).toBe(false);
    }
    for (const over of [{ GMAIL_CLIENT_ID: 'abc.apps.googleusercontent.com' }, { GMAIL_CLIENT_ID: '1-a.apps.googleusercontent.com.evil' }, { GMAIL_ADDRESS: 'x' }]) {
      const cfg = testConfig({ ...LINKED_ENV, ...over });
      expect(cfg.linked.gmail, JSON.stringify(over)).toBeNull();
      expect(cfg.problems).toContain('gmail_config_invalid');
    }
  });

  it('accepts a verified-domain tenant and normalizes case', () => {
    const cfg = testConfig({ ...LINKED_ENV, M365_TENANT_ID: 'Contoso.OnMicrosoft.com', M365_CLIENT_ID: M365_CLIENT.toUpperCase(), M365_MAIL_ADDRESS: 'Owner@Work.Example' });
    expect(cfg.linked.m365).toMatchObject({ tenant: 'contoso.onmicrosoft.com', clientId: M365_CLIENT, address: M365_ADDRESS });
  });

  it('a switch on with nothing else configured reports the provider as invalid', () => {
    const cfg = parseConfig(testEnv({ CAP_GMAIL_MAIL_READ: 'true' }));
    expect(cfg.problems).toContain('gmail_config_invalid');
    expect(cfg.effective['gmail.mail.read']).toBe(false);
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

describe('OAuth details', () => {
  it('the authorize URLs pin the tenant, the client, PKCE S256, the read-only scopes and the bridge callback', () => {
    const cfg = testConfig({ ...LINKED_ENV });
    const m = new URL(authorizeUrl(cfg, 'm365', { state: 'st', codeChallenge: 'ch' })!);
    expect(m.origin + m.pathname).toBe(`https://login.microsoftonline.com/${M365_TENANT}/oauth2/v2.0/authorize`);
    expect(Object.fromEntries(m.searchParams)).toMatchObject({
      client_id: M365_CLIENT, response_type: 'code', redirect_uri: 'https://bridge.test/owner/link/callback', state: 'st',
      code_challenge: 'ch', code_challenge_method: 'S256', login_hint: M365_ADDRESS,
      scope: 'offline_access https://graph.microsoft.com/Mail.Read https://graph.microsoft.com/User.Read',
    });
    const g = new URL(authorizeUrl(cfg, 'gmail', { state: 'st', codeChallenge: 'ch' })!);
    expect(g.origin + g.pathname).toBe('https://accounts.google.com/o/oauth2/v2/auth');
    expect(Object.fromEntries(g.searchParams)).toMatchObject({
      client_id: GMAIL_CLIENT, scope: 'https://www.googleapis.com/auth/gmail.readonly', access_type: 'offline', prompt: 'consent',
      code_challenge_method: 'S256', redirect_uri: 'https://bridge.test/owner/link/callback',
    });
  });

  it('checkScopes accepts read-only grants and refuses anything that could write, send or delete', () => {
    expect(checkScopes('m365', 'https://graph.microsoft.com/Mail.Read https://graph.microsoft.com/User.Read')).toBe('ok');
    expect(checkScopes('m365', 'Mail.Read User.Read profile openid email offline_access')).toBe('ok');
    expect(checkScopes('m365', 'User.Read')).toBe('missing');
    expect(checkScopes('m365', '')).toBe('missing');
    expect(checkScopes('m365', undefined)).toBe('missing');
    for (const extra of ['Mail.ReadWrite', 'Mail.Send', 'https://graph.microsoft.com/Mail.ReadWrite', 'Calendars.ReadWrite', 'Files.Read.All']) {
      expect(checkScopes('m365', `Mail.Read User.Read ${extra}`), extra).toBe('excess');
    }
    expect(checkScopes('gmail', 'https://www.googleapis.com/auth/gmail.readonly')).toBe('ok');
    for (const extra of ['https://mail.google.com/', 'https://www.googleapis.com/auth/gmail.modify', 'https://www.googleapis.com/auth/gmail.send']) {
      expect(checkScopes('gmail', `https://www.googleapis.com/auth/gmail.readonly ${extra}`), extra).toBe('excess');
    }
  });
});
