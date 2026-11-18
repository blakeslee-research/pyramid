// Configuration (DESIGN §4, SEC-16): every setting fails closed on missing, empty, malformed or hostile values;
// capability flags default off; only problem codes (never values) are reported.
import { describe, expect, it } from 'vitest';
import {
  DAILY_CAP_SETTINGS, FAMILIES, getConfig, isBridgeDisabled, isValidCidrSyntax, isValidTimeZone, parseBridgeDisabled, parseConfig, setupTokenStrength,
  type ConfigProblem, type Family,
} from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { encodePathId } from '../../../src/core/ids';
import { fakeRateLimit, TEST_PASSWORD, testEnv } from '../../fakes/test-deps';

const ALL_PROBLEMS: readonly ConfigProblem[] = [
  'hostname_invalid', 'mail_address_invalid', 'imap_user_invalid', 'dav_user_missing', 'password_missing', 'timezone_invalid',
  'allowlist_invalid', 'extra_redirect_invalid', 'ip_extra_invalid', 'mailbox_overrides_invalid', 'ratelimit_binding_missing',
  'setup_token_weak', 'calendar_write_shared_invalid', 'bridge_disabled_invalid',
  'limit_send_per_day_invalid', 'limit_drafts_per_day_invalid', 'limit_mail_updates_per_day_invalid', 'limit_mail_trash_per_day_invalid',
  'limit_calendar_writes_per_day_invalid', 'limit_contact_writes_per_day_invalid', 'limit_deletes_per_day_invalid',
];

/** A bare env: only what is given (plus rate-limit bindings unless removed). */
function bare(over: Record<string, unknown> = {}): Env {
  return { RL_MCP: fakeRateLimit(), RL_AUTH: fakeRateLimit(), PUBLIC_HOSTNAME: 'bridge.test', ...over } as unknown as Env;
}
const cfgOf = (over: Partial<Env> | Record<string, unknown> = {}): ReturnType<typeof parseConfig> => parseConfig(testEnv(over as Partial<Env>));

describe('defaults (nothing configured)', () => {
  const c = parseConfig(bare());

  it('every capability flag is off and nothing is effective', () => {
    for (const f of FAMILIES) {
      expect(c.flags[f], f).toBe(false);
      expect(c.effective[f], f).toBe(false);
    }
  });

  it('has the documented defaults', () => {
    expect(c.hostname).toBe('bridge.test');
    expect(c.origin).toBe('https://bridge.test');
    expect(c.resource).toBe('https://bridge.test/mcp');
    expect(c.disabledByEnv).toBe(false);
    expect(c.mail).toBeNull();
    expect(c.dav).toBeNull();
    expect(c.hasApplePassword).toBe(false);
    expect([...c.allowlist]).toEqual([]);
    expect([...c.selfAddresses]).toEqual([]);
    expect([...c.calendarWriteShared]).toEqual([]);
    expect(c.timeZone).toBe('UTC');
    expect(c.oauth).toEqual({
      mode: 'own',
      redirectUris: ['https://claude.ai/api/mcp/auth_callback', 'https://claude.com/api/mcp/auth_callback'],
      cimdClientIds: ['https://claude.ai/oauth/mcp-oauth-client-metadata'],
      accessTokenTtl: 900, refreshTokenTtl: 2_592_000, refreshTokenIdleTtl: 1_209_600,
    });
    expect(c.ip).toEqual({ enforce: true, cidrs: ['160.79.104.0/21', '153.61.208.0/20'] });
    // No per-day action cap unless the owner sets one (null = no cap).
    expect(c.limits).toEqual({ sendPerDay: null, draftsPerDay: null, mailUpdatesPerDay: null, mailTrashPerDay: null, calendarWritesPerDay: null, contactWritesPerDay: null, deletesPerDay: null });
    expect(c.imapMaxConnections).toBe(2);
    expect(c.mailboxOverrides).toEqual({});
    expect(c.problems).toEqual([]);
  });

  it('FAMILIES lists the seven iCloud families, then the two linked work-account read families, in order', () => {
    expect([...FAMILIES]).toEqual(['mail.read', 'mail.write', 'mail.send', 'calendar.read', 'calendar.write', 'contacts.read', 'contacts.write',
      'm365.mail.read', 'gmail.mail.read']);
  });

  it('the whole config is frozen', () => {
    for (const o of [c, c.flags, c.effective, c.oauth, c.oauth.redirectUris, c.oauth.cimdClientIds, c.ip, c.ip.cidrs, c.limits, c.mailboxOverrides, c.problems]) {
      expect(Object.isFrozen(o)).toBe(true);
    }
    const m = cfgOf();
    expect(Object.isFrozen(m.mail)).toBe(true);
    expect(Object.isFrozen(m.dav)).toBe(true);
  });
});

describe('PUBLIC_HOSTNAME', () => {
  it.each(['mcp.example.com', 'a.b', 'xn--bcher-kva.example', 'a-b.c-d.example', `${'a'.repeat(63)}.example`])('accepts %j', (h) => {
    const c = parseConfig(bare({ PUBLIC_HOSTNAME: h }));
    expect(c.hostname).toBe(h);
    expect(c.origin).toBe(`https://${h}`);
    expect(c.resource).toBe(`https://${h}/mcp`);
    expect(c.problems).not.toContain('hostname_invalid');
  });

  it('trims surrounding whitespace', () => {
    expect(parseConfig(bare({ PUBLIC_HOSTNAME: '  mcp.example.com ' })).hostname).toBe('mcp.example.com');
  });

  it.each([
    undefined, '', '   ', 'Bridge.Test', 'localhost', '1.2.3.4', '10.0.0.1', 'mcp.example.com.', '.mcp.example.com', 'https://mcp.example.com',
    'mcp.example.com:443', 'mcp.example.com/x', 'mcp.example.com/mcp', '-a.example.com', 'a-.example.com', 'a_b.example.com', '*.example.com',
    'mcp .example.com', 'mcp..example.com', 'bücher.example', 'mcp.example.com\nx', 'user@mcp.example.com', '[::1]', `${'a'.repeat(64)}.example`,
    `${'a.'.repeat(127)}com`, 42, true,
  ])('rejects %j (hostname_invalid; no origin or resource)', (h) => {
    const c = parseConfig(bare({ PUBLIC_HOSTNAME: h }));
    expect(c.problems).toContain('hostname_invalid');
    expect(c.hostname).toBe('');
    expect(c.origin).toBe('');
    expect(c.resource).toBe('');
  });
});

describe('capability flags and effective families (SEC-16)', () => {
  it.each(['TRUE', 'True', ' true', 'true ', '1', 'yes', 'on', 'enabled', '', 'false'])('%j is OFF', (v) => {
    const c = cfgOf(Object.fromEntries(['CAP_MAIL_READ', 'CAP_MAIL_WRITE', 'CAP_MAIL_SEND', 'CAP_CALENDAR_READ', 'CAP_CALENDAR_WRITE', 'CAP_CONTACTS_READ', 'CAP_CONTACTS_WRITE'].map((k) => [k, v])));
    for (const f of FAMILIES) expect(c.flags[f], f).toBe(false);
  });

  it('a non-string true is OFF', () => {
    const c = parseConfig(bare({ CAP_MAIL_READ: true, CAP_CALENDAR_READ: 1 }));
    expect(c.flags['mail.read']).toBe(false);
    expect(c.flags['calendar.read']).toBe(false);
  });

  const VARS: Record<Family, string> = {
    'mail.read': 'CAP_MAIL_READ', 'mail.write': 'CAP_MAIL_WRITE', 'mail.send': 'CAP_MAIL_SEND', 'calendar.read': 'CAP_CALENDAR_READ',
    'calendar.write': 'CAP_CALENDAR_WRITE', 'contacts.read': 'CAP_CONTACTS_READ', 'contacts.write': 'CAP_CONTACTS_WRITE',
    'm365.mail.read': 'CAP_M365_MAIL_READ', 'gmail.mail.read': 'CAP_GMAIL_MAIL_READ',
  };

  it('all 128 flag combinations: effective = flag && prerequisites; write never needs read', () => {
    for (let mask = 0; mask < 128; mask++) {
      const over: Record<string, string> = {};
      FAMILIES.forEach((f, i) => { over[VARS[f]] = mask & (1 << i) ? 'true' : 'false'; });
      for (const prereq of ['all', 'noPassword', 'noMail', 'noDav'] as const) {
        const extra = prereq === 'noPassword' ? { APPLE_APP_PASSWORD: undefined } : prereq === 'noMail' ? { MAIL_ADDRESS: 'not-an-address' } : prereq === 'noDav' ? { DAV_USERNAME: undefined } : {};
        const c = cfgOf({ ...over, ...extra });
        FAMILIES.forEach((f, i) => {
          const flag = (mask & (1 << i)) !== 0;
          const ok = prereq === 'all' || (prereq === 'noMail' && !f.startsWith('mail.')) || (prereq === 'noDav' && f.startsWith('mail.'));
          expect(c.flags[f]).toBe(flag);
          expect(c.effective[f], `${mask} ${prereq} ${f}`).toBe(flag && ok);
        });
      }
    }
  });

  it('missing password turns every Apple family off and reports password_missing', () => {
    for (const pw of [undefined, '']) {
      const c = cfgOf({ APPLE_APP_PASSWORD: pw });
      expect(c.hasApplePassword).toBe(false);
      for (const f of FAMILIES) expect(c.effective[f]).toBe(false);
      expect(c.problems).toContain('password_missing');
    }
  });
});

describe('mail identity', () => {
  it('normalizes MAIL_ADDRESS and derives the IMAP/SMTP users and domain', () => {
    expect(cfgOf({ MAIL_ADDRESS: ' Owner@iCloud.com ' }).mail).toEqual({ address: 'owner@icloud.com', imapUser: 'owner@icloud.com', smtpUser: 'owner@icloud.com', domain: 'icloud.com' });
  });

  it.each(['not-an-address', 'Owner <owner@icloud.com>', 'owner@icloud.com,evil@x.com', 'owner@icloud', 'ow ner@icloud.com', 'оwner@icloud.com'])(
    'invalid MAIL_ADDRESS %j → mail null, mail families off, mail_address_invalid', (v) => {
      const c = cfgOf({ MAIL_ADDRESS: v });
      expect(c.mail).toBeNull();
      expect(c.effective['mail.read']).toBe(false);
      expect(c.effective['mail.send']).toBe(false);
      expect(c.problems).toContain('mail_address_invalid');
      expect(c.effective['calendar.read']).toBe(true);
    },
  );

  it('missing MAIL_ADDRESS is a problem only when a mail family is flagged', () => {
    expect(cfgOf({ MAIL_ADDRESS: undefined }).problems).toContain('mail_address_invalid');
    expect(cfgOf({ MAIL_ADDRESS: '', CAP_MAIL_READ: 'false', CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false' }).problems).not.toContain('mail_address_invalid');
  });

  it('IMAP_USERNAME: empty → the address; a local part; a full address (normalized)', () => {
    expect(cfgOf({ IMAP_USERNAME: '' }).mail?.imapUser).toBe('owner@icloud.com');
    expect(cfgOf({ IMAP_USERNAME: 'owner' }).mail?.imapUser).toBe('owner');
    expect(cfgOf({ IMAP_USERNAME: 'Other@Me.com' }).mail?.imapUser).toBe('other@me.com');
  });

  it.each(['a b', 'owner@icloud', 'x"y', 'a\r\nb', 'owner\u0000', 'é', 'a'.repeat(65), 'a@b@c.de'])('invalid IMAP_USERNAME %j → mail off + imap_user_invalid', (v) => {
    const c = cfgOf({ IMAP_USERNAME: v });
    expect(c.mail).toBeNull();
    expect(c.effective['mail.read']).toBe(false);
    expect(c.problems).toContain('imap_user_invalid');
  });
});

describe('DAV identity, secrets', () => {
  it('normalizes DAV_USERNAME', () => {
    expect(cfgOf({ DAV_USERNAME: ' Owner@Example.COM ' }).dav).toEqual({ user: 'owner@example.com' });
  });

  it.each([undefined, '', '  ', 'owner', 'a@b', 'x <owner@example.com>'])('DAV_USERNAME %j → dav null, DAV families off, dav_user_missing', (v) => {
    const c = cfgOf({ DAV_USERNAME: v });
    expect(c.dav).toBeNull();
    for (const f of ['calendar.read', 'calendar.write', 'contacts.read', 'contacts.write'] as const) expect(c.effective[f]).toBe(false);
    expect(c.effective['mail.read']).toBe(true);
    expect(c.problems).toContain('dav_user_missing');
  });

  it('SETUP_TOKEN shorter than 32 chars or of low entropy is reported weak; absent, empty or strong is not', () => {
    expect(cfgOf({ SETUP_TOKEN: 'Kx7q-Rm2p-W9vz-Ld4n-Hb8s-Tj3y-Fc6'.slice(0, 31) }).problems).toContain('setup_token_weak');
    expect(cfgOf({ SETUP_TOKEN: 'Kx7q-Rm2p-W9vz-Ld4n-Hb8s-Tj3y-Fc6g' }).problems).not.toContain('setup_token_weak');
    expect(cfgOf({ SETUP_TOKEN: 'x'.repeat(32) }).problems).toContain('setup_token_weak');   // review R-6
    expect(cfgOf({ SETUP_TOKEN: '' }).problems).not.toContain('setup_token_weak');
    expect(cfgOf({}).problems).not.toContain('setup_token_weak');
  });
});

describe('setupTokenStrength (review R-6)', () => {
  it.each([
    ['one character', 'x'.repeat(48)],
    ['two characters alternating', 'ab'.repeat(20)],
    ['fewer than 6 distinct characters', '0000000011111111222222223333333344444444'],
    ['one character filling half', `${'z'.repeat(20)}Kx7qRm2pW9vzLd4nHb8s`],
    ['a repeated word', 'password'.repeat(4)],
    ['a repeated block with a partial tail', 'Password1Password1Password1Passw'],
    ['a digit sequence', '12345678901234567890123456789012'],
    ['an alphabet sequence', 'abcdefghijklmnopqrstuvwxyz012345'],
    ['a descending sequence', 'zyxwvutsrqponmlkjihgfedcba987654'],
    ['doubled steps', 'aabbccddeeffgghhiijjkkllmmnnoopp'],
    ['the former test token', 'setup-token-0123456789-abcdefghijklmnopqrstuv'],
    ['31 characters', 'Kx7q-Rm2p-W9vz-Ld4n-Hb8s-Tj3y-F'],
  ])('%s is weak', (_label, token) => {
    expect(setupTokenStrength(token)).toBe('weak');
  });
  it.each([
    ['a random-looking token', 'Kx7q-Rm2p-W9vz-Ld4n-Hb8s-Tj3y-Fc6g-Qe5w'],
    ['a passphrase', 'correct-horse-battery-staple-orbit-9'],
    ['symbols and letters', 'R7t!kQ2#vZ9mL4$xW8pN3&bF6hJ1@cY5'],
  ])('%s is strong', (_label, token) => {
    expect(setupTokenStrength(token)).toBe('strong');
  });
  it('absent or empty is absent; anything not a string is absent', () => {
    expect(setupTokenStrength(undefined)).toBe('absent');
    expect(setupTokenStrength('')).toBe('absent');
    expect(setupTokenStrength(42)).toBe('absent');
  });
  it('random tokens in the documented forms pass (openssl rand -hex 24 / -base64 36, and 32 random hex)', () => {
    const hex = (n: number): string => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, '0')).join('');
    const b64 = (n: number): string => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(n))));
    for (let i = 0; i < 2000; i++) {
      expect(setupTokenStrength(hex(24))).toBe('strong');   // 48 hex chars
      expect(setupTokenStrength(hex(16))).toBe('strong');   // 32 hex chars, the hardest common case
      expect(setupTokenStrength(b64(36))).toBe('strong');   // 48 base64 chars
    }
  });
});

describe('time zone', () => {
  it.each(['UTC', 'Europe/Berlin', 'America/Argentina/Buenos_Aires', 'Etc/GMT+5', 'America/Port-au-Prince'])('isValidTimeZone(%j) is true', (tz) => {
    expect(isValidTimeZone(tz)).toBe(true);
  });

  it.each(['', ' UTC', 'UTC ', 'Mars/Phobos', '../etc/passwd', 'Europe/../Berlin', 'Europe//Berlin', '/Europe', 'Europe/', 'a/b/c/d', '1UTC',
    'Europe/Berlin\n', `A${'b'.repeat(64)}`, 'Europe\\Berlin', '+05:00'])('isValidTimeZone(%j) is false', (tz) => {
    expect(isValidTimeZone(tz)).toBe(false);
  });

  it('isValidTimeZone rejects non-strings', () => {
    expect(isValidTimeZone(undefined as unknown as string)).toBe(false);
    expect(isValidTimeZone({ toString: () => 'UTC' } as unknown as string)).toBe(false);
  });

  it('invalid OWNER_TIMEZONE → UTC + timezone_invalid; valid is kept', () => {
    expect(cfgOf({ OWNER_TIMEZONE: 'Europe/Berlin' }).timeZone).toBe('Europe/Berlin');
    const c = cfgOf({ OWNER_TIMEZONE: 'Mars/Phobos' });
    expect(c.timeZone).toBe('UTC');
    expect(c.problems).toContain('timezone_invalid');
    expect(cfgOf({ OWNER_TIMEZONE: '' }).problems).not.toContain('timezone_invalid');
  });
});

describe('OUTBOUND_ALLOWLIST', () => {
  // Since Run 2 S2 the variable is an optional legacy ceiling and the panel's policy section holds the list: absent is nobody
  // (not the owner's own address, as before), and the ceiling the variable would impose is recorded as "none" (null).
  it('absent → nobody (self addresses never added; the panel sets the list) and no legacy ceiling', () => {
    const c = cfgOf({ OUTBOUND_ALLOWLIST: undefined });
    expect([...c.allowlist]).toEqual([]);
    expect(c.allowlist.has('owner@icloud.com')).toBe(false);
    expect(c.allowlist.has('owner@me.com')).toBe(false);
    expect(c.legacyCeilings.outboundAllowlist).toBeNull();
  });

  it('absent with no valid MAIL_ADDRESS → nobody', () => {
    expect([...cfgOf({ OUTBOUND_ALLOWLIST: undefined, MAIL_ADDRESS: 'bad' }).allowlist]).toEqual([]);
  });

  it.each(['', '   ', '\t'])('present and empty %j → nobody, no problem', (v) => {
    const c = cfgOf({ OUTBOUND_ALLOWLIST: v });
    expect([...c.allowlist]).toEqual([]);
    expect(c.problems).not.toContain('allowlist_invalid');
  });

  it('parses comma-separated exact addresses case-insensitively', () => {
    expect([...cfgOf({ OUTBOUND_ALLOWLIST: ' A@X.com , mailto:b@y.org,a@x.com' }).allowlist]).toEqual(['a@x.com', 'b@y.org']);
  });

  it.each([
    'friend@example.org,"x" <evil@x.com>', 'friend@example.org,', ',friend@example.org', 'friend@example.org,,b@y.org', 'friend@example.org;evil@x.com',
    'Friend <friend@example.org>', 'friend@example.org evil@x.com', '@example.org', 'example.org', 'friend@exаmple.org',
    'friend@example.org\nevil@x.com',
  ])('any invalid entry in %j → nobody + allowlist_invalid (fails closed)', (v) => {
    const c = cfgOf({ OUTBOUND_ALLOWLIST: v });
    expect([...c.allowlist]).toEqual([]);
    expect(c.problems).toContain('allowlist_invalid');
  });

  it('has no wildcards: "*@example.org" is the literal (legal) address, matching nobody else', () => {
    const c = cfgOf({ OUTBOUND_ALLOWLIST: '*@example.org' });
    expect([...c.allowlist]).toEqual(['*@example.org']);
    expect(c.allowlist.has('friend@example.org')).toBe(false);
  });

  it('a non-string value is treated as absent (never as a list)', () => {
    const c = parseConfig(bare({ MAIL_ADDRESS: 'owner@icloud.com', OUTBOUND_ALLOWLIST: ['evil@x.com'] }));
    expect([...c.allowlist]).toEqual([]);
    expect(c.legacyCeilings.outboundAllowlist).toBeNull();
  });
});

describe('selfAddresses', () => {
  it.each(['icloud.com', 'me.com', 'mac.com'])('an @%s MAIL_ADDRESS derives all three Apple aliases plus the DAV user', (d) => {
    const c = cfgOf({ MAIL_ADDRESS: `Owner@${d.toUpperCase()}` });
    expect([...c.selfAddresses].sort()).toEqual(['owner@example.com', 'owner@icloud.com', 'owner@mac.com', 'owner@me.com']);
  });

  it('a non-Apple MAIL_ADDRESS derives no aliases', () => {
    expect([...cfgOf({ MAIL_ADDRESS: 'me@icloud.com.evil.tld' }).selfAddresses].sort()).toEqual(['me@icloud.com.evil.tld', 'owner@example.com']);
    expect([...cfgOf({ MAIL_ADDRESS: 'me@sub.icloud.com' }).selfAddresses].sort()).toEqual(['me@sub.icloud.com', 'owner@example.com']);
  });

  it('nothing is self when no identity is configured', () => {
    expect([...cfgOf({ MAIL_ADDRESS: undefined, DAV_USERNAME: undefined }).selfAddresses]).toEqual([]);
  });
});

describe('CALENDAR_WRITE_SHARED', () => {
  const a = encodePathId('k1', '/123/calendars/a/');
  const b = encodePathId('k1', '/123/calendars/b/');

  it('keeps valid CalendarIds, ignores blanks', () => {
    expect([...cfgOf({ CALENDAR_WRITE_SHARED: ` ${a} ,, ${b} ` }).calendarWriteShared]).toEqual([a, b]);
  });

  it('as a ceiling over the panel list: present, even empty, is a ceiling (empty = none); absent is no ceiling (A-3)', () => {
    expect(cfgOf({ CALENDAR_WRITE_SHARED: '' }).legacyCeilings.writableSharedCalendars).toEqual([]);
    expect(cfgOf({ CALENDAR_WRITE_SHARED: '   ' }).legacyCeilings.writableSharedCalendars).toEqual([]);
    expect(cfgOf({ CALENDAR_WRITE_SHARED: `${a}` }).legacyCeilings.writableSharedCalendars).toEqual([a]);
    expect(cfgOf({ CALENDAR_WRITE_SHARED: undefined }).legacyCeilings.writableSharedCalendars).toBeNull();
    // The same rule as OUTBOUND_ALLOWLIST.
    expect(cfgOf({ OUTBOUND_ALLOWLIST: '' }).legacyCeilings.outboundAllowlist).toEqual([]);
  });

  it.each(['e1.AAAA', 'k1.', 'k1.AA', 'k1.AAAA=', 'k1.AA AA', '/123/calendars/a/', 'K1.AAAA', `k1.${'A'.repeat(1401)}`])('ignores %j with a problem', (v) => {
    const c = cfgOf({ CALENDAR_WRITE_SHARED: `${a},${v}` });
    expect([...c.calendarWriteShared]).toEqual([a]);
    expect(c.problems).toContain('calendar_write_shared_invalid');
  });
});

describe('OAuth settings', () => {
  it('OAUTH_CLIENT_MODE is cimd only for exactly "cimd"', () => {
    expect(cfgOf({ OAUTH_CLIENT_MODE: 'cimd' }).oauth.mode).toBe('cimd');
    for (const v of ['CIMD', 'dcr', '', 'own', 'x']) expect(cfgOf({ OAUTH_CLIENT_MODE: v }).oauth.mode).toBe('own');
  });

  it('appends a valid extra redirect URI once', () => {
    expect(cfgOf({ OAUTH_EXTRA_REDIRECT_URI: 'https://claude.com/api/other/callback' }).oauth.redirectUris).toEqual([
      'https://claude.ai/api/mcp/auth_callback', 'https://claude.com/api/mcp/auth_callback', 'https://claude.com/api/other/callback',
    ]);
    expect(cfgOf({ OAUTH_EXTRA_REDIRECT_URI: 'https://claude.ai/api/mcp/auth_callback' }).oauth.redirectUris).toHaveLength(2);
  });

  it.each([
    'https://claude.ai/x?y=1', 'https://claude.ai/x#f', 'https://claude.ai/x?', 'http://claude.ai/x', 'https://claude.ai.evil.com/x',
    'https://evil.com/https://claude.ai/', 'https://claude.ai:8443/x', 'https://claude.ai:443/x', 'https://user@claude.ai/x', 'https://claude.ai@evil.com/x',
    'https://claude.ai/../x', 'https://claude.ai/a/./b', 'https://claude.ai/%2e%2e/x', 'https://CLAUDE.ai/x', 'https://claude.ai', 'https://claude.ai/x y',
    'https://claude.ai\\x', 'https://claude.ai/x\\y', 'https://claude.ai/é', 'javascript:alert(1)', 'https://anthropic.com/x',
  ])('ignores %j with extra_redirect_invalid', (v) => {
    const c = cfgOf({ OAUTH_EXTRA_REDIRECT_URI: v });
    expect(c.oauth.redirectUris).toHaveLength(2);
    expect(c.problems).toContain('extra_redirect_invalid');
  });

  it('cimdClientIds is fixed', () => {
    expect(cfgOf({ OAUTH_CLIENT_MODE: 'cimd' }).oauth.cimdClientIds).toEqual(['https://claude.ai/oauth/mcp-oauth-client-metadata']);
  });
});

describe('IP allowlist', () => {
  it('enforced unless exactly "off"', () => {
    expect(cfgOf({ IP_ALLOWLIST_MODE: 'off' }).ip.enforce).toBe(false);
    for (const v of ['OFF', ' off', 'off ', 'false', '0', '', 'disabled', undefined]) expect(cfgOf({ IP_ALLOWLIST_MODE: v }).ip.enforce, String(v)).toBe(true);
  });

  it('adds valid extra CIDRs (lowercased, de-duplicated)', () => {
    expect(cfgOf({ IP_ALLOWLIST_EXTRA: ' 10.0.0.0/8, 2001:DB8::/32 ,160.79.104.0/21,' }).ip.cidrs).toEqual([
      '160.79.104.0/21', '153.61.208.0/20', '10.0.0.0/8', '2001:db8::/32',
    ]);
  });

  it.each([
    '10.0.0.0', '10.0.0.0/', '10.0.0.0/33', '10.0.0.0/-1', '256.0.0.0/8', '10.0.0/8', '01.2.3.4/8', '1.2.3.4/08', '1.2.3.4/8/8', '1.2.3.4 /8',
    '::/129', '1::2::3/64', ':::/64', 'fe80::1%eth0/64', '1:2:3:4:5:6:7:8:9/64', '1:2:3:4:5:6:7/64', 'g::/16', 'evil', '/8', '0x0a.0.0.0/8',
    '1.2.3.4/3e1', '::ffff:1.2.3/96', '1.2.3.4\n/8',
  ])('ignores %j with ip_extra_invalid', (v) => {
    const c = cfgOf({ IP_ALLOWLIST_EXTRA: `10.1.0.0/16,${v}` });
    expect(c.ip.cidrs).toEqual(['160.79.104.0/21', '153.61.208.0/20', '10.1.0.0/16']);
    expect(c.problems).toContain('ip_extra_invalid');
  });

  it('isValidCidrSyntax accepts well-formed IPv4/IPv6 CIDRs', () => {
    for (const s of ['0.0.0.0/0', '255.255.255.255/32', '::/0', '::1/128', '2001:db8::/32', '::ffff:1.2.3.4/128', '1:2:3:4:5:6:7:8/64', '1::/16', '1:2:3:4:5:6:1.2.3.4/96']) {
      expect(isValidCidrSyntax(s), s).toBe(true);
    }
  });
});

describe('limits: optional per-day action caps (absent or empty = no cap; invalid = 0 + a problem)', () => {
  const CAPS = [
    ['LIMIT_SEND_PER_DAY', 'sendPerDay', 500, 'limit_send_per_day_invalid'],
    ['LIMIT_DRAFTS_PER_DAY', 'draftsPerDay', 1000, 'limit_drafts_per_day_invalid'],
    ['LIMIT_MAIL_UPDATES_PER_DAY', 'mailUpdatesPerDay', 5000, 'limit_mail_updates_per_day_invalid'],
    ['LIMIT_MAIL_TRASH_PER_DAY', 'mailTrashPerDay', 500, 'limit_mail_trash_per_day_invalid'],
    ['LIMIT_CALENDAR_WRITES_PER_DAY', 'calendarWritesPerDay', 1000, 'limit_calendar_writes_per_day_invalid'],
    ['LIMIT_CONTACT_WRITES_PER_DAY', 'contactWritesPerDay', 1000, 'limit_contact_writes_per_day_invalid'],
    ['LIMIT_DELETES_PER_DAY', 'deletesPerDay', 100, 'limit_deletes_per_day_invalid'],
  ] as const;

  it('DAILY_CAP_SETTINGS names exactly these variables, ranges and problem codes, one per limits field', () => {
    expect(Object.keys(DAILY_CAP_SETTINGS)).toEqual(CAPS.map((c) => c[1]));
    for (const [name, key, max, code] of CAPS) expect(DAILY_CAP_SETTINGS[key]).toEqual({ variable: name, max, problem: code });
    expect(Object.isFrozen(DAILY_CAP_SETTINGS)).toBe(true);
  });

  it.each(CAPS)('%s: absent or empty → null (no cap), no problem', (name, key, _max, code) => {
    for (const v of [undefined, null, '', ' ', '\t \n']) {
      const c = cfgOf({ [name]: v });
      expect(c.limits[key], JSON.stringify(v)).toBeNull();
      expect(c.problems, JSON.stringify(v)).not.toContain(code);
    }
  });

  it.each(CAPS)('%s: a whole number in [0, max] → that cap (0 = none allowed), no problem', (name, key, max, code) => {
    for (const [v, n] of [['7', 7], [' 7 ', 7], ['0', 0], ['007', 7], ['0'.repeat(30), 0], [String(max), max], [7, 7], [0, 0]] as const) {
      const c = cfgOf({ [name]: v });
      expect(c.limits[key], JSON.stringify(v)).toBe(n);
      expect(c.problems, JSON.stringify(v)).not.toContain(code);
    }
  });

  it.each(CAPS)('%s: anything else fails CLOSED → 0 (refused) and %s, never "no cap"', (name, key, max, code) => {
    const bad: unknown[] = ['+7', '-0', '-5', `-${'9'.repeat(30)}`, String(max + 1), '9'.repeat(30), '1e3', '12.5', '0x10', 'abc',
      '7 days', 'Infinity', 'NaN', '٣', '1_000', '--1', 'unlimited', 'none', 'off', -1, 1.5, max + 1, Number.NaN,
      Number.POSITIVE_INFINITY, true, {}, ['7']];
    for (const v of bad) {
      const c = cfgOf({ [name]: v });
      expect(c.limits[key], String(v)).toBe(0);
      expect(c.problems, String(v)).toContain(code);
      // Only this variable's cap is affected; the other caps stay unset.
      for (const [, other] of CAPS) if (other !== key) expect(c.limits[other], `${String(v)} ${other}`).toBeNull();
      expect(c.problems.filter((p) => p.startsWith('limit_')), String(v)).toEqual([code]);
    }
  });

  it('each invalid variable raises its own code; an invalid value is never echoed', () => {
    const env: Record<string, string> = {};
    for (const [name] of CAPS) env[name] = `${name.toLowerCase()}-secret-value`;
    const c = cfgOf(env);
    expect(c.problems).toEqual(expect.arrayContaining(CAPS.map((x) => x[3])));
    for (const [, key] of CAPS) expect(c.limits[key]).toBe(0);
    expect(JSON.stringify(c, (_k, v: unknown) => (v instanceof Set ? [...v] : v))).not.toContain('secret-value');
  });

  it('caps are independent: setting one leaves the others unset', () => {
    const c = cfgOf({ LIMIT_DELETES_PER_DAY: '10', LIMIT_SEND_PER_DAY: '' });
    expect(c.limits).toEqual({ sendPerDay: null, draftsPerDay: null, mailUpdatesPerDay: null, mailTrashPerDay: null, calendarWritesPerDay: null, contactWritesPerDay: null, deletesPerDay: 10 });
    expect(c.problems).toEqual([]);
  });

  it('IMAP_MAX_CONNECTIONS defaults to 2 and is clamped to 1–3', () => {
    expect(cfgOf({ IMAP_MAX_CONNECTIONS: '0' }).imapMaxConnections).toBe(1);
    expect(cfgOf({ IMAP_MAX_CONNECTIONS: '3' }).imapMaxConnections).toBe(3);
    expect(cfgOf({ IMAP_MAX_CONNECTIONS: '50' }).imapMaxConnections).toBe(3);
    expect(cfgOf({ IMAP_MAX_CONNECTIONS: 'x' }).imapMaxConnections).toBe(2);
  });
});

describe('MAILBOX_OVERRIDES', () => {
  it('accepts known roles with sane names', () => {
    expect(cfgOf({ MAILBOX_OVERRIDES: '{"sent":"Sent Messages","trash":"Deleted Messages"}' }).mailboxOverrides).toEqual({ sent: 'Sent Messages', trash: 'Deleted Messages' });
  });

  it.each([
    '{', '[]', '"sent"', 'null', '42', '{"spam":"Junk"}', '{"Sent":"x"}', '{"sent":1}', '{"sent":""}', '{"sent":"a\\r\\nb"}', '{"sent":"a\\u0000"}',
    `{"sent":"${'x'.repeat(201)}"}`, '{"__proto__":"x"}', '{"constructor":"x"}', '{"sent":["x"]}',
  ])('ignores %j with mailbox_overrides_invalid', (v) => {
    const c = cfgOf({ MAILBOX_OVERRIDES: v });
    expect(c.mailboxOverrides).toEqual({});
    expect(c.problems).toContain('mailbox_overrides_invalid');
  });
});

describe('bindings, kill switch, problem reporting', () => {
  it('a missing rate-limit binding → ratelimit_binding_missing', () => {
    expect(parseConfig(bare({ RL_MCP: undefined })).problems).toContain('ratelimit_binding_missing');
    expect(parseConfig(bare({ RL_AUTH: null })).problems).toContain('ratelimit_binding_missing');
    expect(parseConfig(bare()).problems).not.toContain('ratelimit_binding_missing');
  });

  it('BRIDGE_DISABLED fails closed: only absent, empty or "false" (trimmed, any case) keep the bridge on (review R-4)', () => {
    for (const v of [undefined, '', '   ', 'false', 'FALSE', 'False', ' false ', 'false\n']) {
      const c = cfgOf({ BRIDGE_DISABLED: v });
      expect(c.disabledByEnv, JSON.stringify(v)).toBe(false);
      expect(c.problems, JSON.stringify(v)).not.toContain('bridge_disabled_invalid');
    }
    for (const v of ['true', 'TRUE', 'True', ' true', 'true\n']) {
      const c = cfgOf({ BRIDGE_DISABLED: v });
      expect(c.disabledByEnv, JSON.stringify(v)).toBe(true);
      expect(c.problems, JSON.stringify(v)).not.toContain('bridge_disabled_invalid');
    }
    // Any other value is a typo during an incident: disabled, and reported.
    for (const v of ['1', '0', 'yes', 'no', 'on', 'off', 'disabled', 'ture', 'flase', 'true!', 'false false']) {
      const c = cfgOf({ BRIDGE_DISABLED: v });
      expect(c.disabledByEnv, JSON.stringify(v)).toBe(true);
      expect(c.problems, JSON.stringify(v)).toContain('bridge_disabled_invalid');
    }
  });

  it('parseBridgeDisabled / isBridgeDisabled are the one shared rule (app.ts uses it before any other parsing)', () => {
    expect(parseBridgeDisabled(undefined)).toEqual({ disabled: false, invalid: false });
    expect(parseBridgeDisabled(null)).toEqual({ disabled: false, invalid: false });
    expect(parseBridgeDisabled(' False ')).toEqual({ disabled: false, invalid: false });
    expect(parseBridgeDisabled('TRUE')).toEqual({ disabled: true, invalid: false });
    expect(parseBridgeDisabled('yes')).toEqual({ disabled: true, invalid: true });
    expect(parseBridgeDisabled(1)).toEqual({ disabled: true, invalid: true });
    expect(isBridgeDisabled('on')).toBe(true);
    expect(isBridgeDisabled('false')).toBe(false);
  });

  it('problems are unique known codes, and no secret or config value is ever echoed', () => {
    const hostile = {
      PUBLIC_HOSTNAME: 'EVIL-HOST', MAIL_ADDRESS: 'mail-secret-value', IMAP_USERNAME: 'imap secret', DAV_USERNAME: 'dav-secret',
      OWNER_TIMEZONE: 'tz-secret/x/y/z', OUTBOUND_ALLOWLIST: 'allow-secret', OAUTH_EXTRA_REDIRECT_URI: 'redirect-secret',
      IP_ALLOWLIST_EXTRA: 'ip-secret', MAILBOX_OVERRIDES: '{"x":"mbox-secret"}', CALENDAR_WRITE_SHARED: 'cal-secret',
      SETUP_TOKEN: 'short-setup-secret', APPLE_APP_PASSWORD: TEST_PASSWORD, RL_MCP: undefined, BRIDGE_DISABLED: 'kill-secret',
    };
    const c = parseConfig(testEnv(hostile));
    expect(new Set(c.problems).size).toBe(c.problems.length);
    for (const p of c.problems) expect(ALL_PROBLEMS).toContain(p);
    const dump = JSON.stringify(c, (_k, v: unknown) => (v instanceof Set ? [...v] : v));
    for (const secret of [TEST_PASSWORD, 'short-setup-secret', 'secret', 'EVIL']) expect(dump).not.toContain(secret);
    expect(c.problems).toEqual(expect.arrayContaining(['hostname_invalid', 'mail_address_invalid', 'dav_user_missing', 'timezone_invalid',
      'allowlist_invalid', 'extra_redirect_invalid', 'ip_extra_invalid', 'mailbox_overrides_invalid', 'calendar_write_shared_invalid',
      'setup_token_weak', 'ratelimit_binding_missing', 'bridge_disabled_invalid']));
    expect(c.disabledByEnv).toBe(true);
  });

  it('never reads properties off a hostile env through getters into the output', () => {
    const env = testEnv();
    Object.defineProperty(env, 'APPLE_APP_PASSWORD', { get: () => TEST_PASSWORD, enumerable: true });
    expect(JSON.stringify(parseConfig(env), (_k, v: unknown) => (v instanceof Set ? [...v] : v))).not.toContain(TEST_PASSWORD);
  });
});

describe('getConfig memoization', () => {
  it('returns the same object for an unchanged env and re-parses on any var or secret-presence change', () => {
    const e1 = testEnv({ OWNER_TIMEZONE: 'Europe/Paris' });
    const a = getConfig(e1);
    expect(getConfig(testEnv({ OWNER_TIMEZONE: 'Europe/Paris' }))).toBe(a);
    const b = getConfig(testEnv({ OWNER_TIMEZONE: 'Europe/Rome' }));
    expect(b).not.toBe(a);
    expect(b.timeZone).toBe('Europe/Rome');
    const c = getConfig(testEnv({ OWNER_TIMEZONE: 'Europe/Rome', APPLE_APP_PASSWORD: undefined }));
    expect(c.hasApplePassword).toBe(false);
    const d = getConfig(testEnv({ OWNER_TIMEZONE: 'Europe/Rome', CAP_MAIL_SEND: 'false' }));
    expect(d.flags['mail.send']).toBe(false);
    const e = getConfig(testEnv({ OWNER_TIMEZONE: 'Europe/Rome', CAP_MAIL_SEND: 'false', RL_AUTH: undefined }));
    expect(e.problems).toContain('ratelimit_binding_missing');
    const f = getConfig(testEnv({ OWNER_TIMEZONE: 'Europe/Rome', CAP_MAIL_SEND: 'false', RL_AUTH: undefined, SETUP_TOKEN: 'short' }));
    expect(f.problems).toContain('setup_token_weak');
    // The memo key follows the token's strength, not only its length (both tokens below have 39 characters).
    const g = getConfig(testEnv({ OWNER_TIMEZONE: 'Europe/Rome', SETUP_TOKEN: 'Kx7q-Rm2p-W9vz-Ld4n-Hb8s-Tj3y-Fc6g-Qe5w' }));
    expect(g.problems).not.toContain('setup_token_weak');
    const w = getConfig(testEnv({ OWNER_TIMEZONE: 'Europe/Rome', SETUP_TOKEN: 'x'.repeat(39) }));
    expect(w.problems).toContain('setup_token_weak');
    // The trash cap is part of the key (a changed LIMIT_MAIL_TRASH_PER_DAY takes effect without a new isolate).
    const t1 = getConfig(testEnv({ LIMIT_MAIL_TRASH_PER_DAY: '7' }));
    expect(t1.limits.mailTrashPerDay).toBe(7);
    expect(getConfig(testEnv({ LIMIT_MAIL_TRASH_PER_DAY: '8' })).limits.mailTrashPerDay).toBe(8);
    // Removing the cap again (absent, or empty) takes effect too: no cap.
    expect(getConfig(testEnv({})).limits.mailTrashPerDay).toBeNull();
    expect(getConfig(testEnv({ LIMIT_MAIL_TRASH_PER_DAY: '' })).limits.mailTrashPerDay).toBeNull();
    expect(getConfig(testEnv({ LIMIT_MAIL_TRASH_PER_DAY: 'x' })).problems).toContain('limit_mail_trash_per_day_invalid');
  });
});

describe('unreplaced REPLACE_ME placeholders fail closed (shipped wrangler.jsonc)', () => {
  it('identity placeholders do not validate: their families are off and the problems are reported, nothing throws', () => {
    const c = cfgOf({ MAIL_ADDRESS: 'REPLACE_ME', DAV_USERNAME: 'REPLACE_ME', OUTBOUND_ALLOWLIST: '' });
    expect(c.mail).toBeNull();
    expect(c.dav).toBeNull();
    for (const f of FAMILIES) expect(c.effective[f], f).toBe(false);
    expect(c.problems).toEqual(expect.arrayContaining(['mail_address_invalid', 'dav_user_missing']));
    expect([...c.allowlist]).toEqual([]);
    expect([...c.selfAddresses]).toEqual([]);
  });

  it('a placeholder hostname is hostname_invalid (every request answers 503)', () => {
    const c = cfgOf({ PUBLIC_HOSTNAME: 'REPLACE_ME' });
    expect(c.problems).toContain('hostname_invalid');
    expect(c.origin).toBe('');
  });
});
