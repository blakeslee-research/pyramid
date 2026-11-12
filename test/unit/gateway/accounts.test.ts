// src/gateway/accounts.ts and src/gateway/contract.ts (GATEWAY-P4b plan §3). The icloud session account is derived from
// today's parsed Config exactly as today's mail code derives the logins (cfg.mail.imapUser and cfg.mail.smtpUser), names
// its secret without holding it, and carries no secret value anywhere. contract.ts is types only.
import { describe, expect, it } from 'vitest';
import type { Env } from '../../../src/core/env';
import * as contract from '../../../src/gateway/contract';
import { icloudSessionAccount, type SessionAccount } from '../../../src/gateway/accounts';
import { TEST_PASSWORD, testConfig } from '../../fakes/test-deps';
import { importsOf, stripSource } from '../../security/scan-lib';

const OTHER_PASSWORD = 'zz-distinct-app-password-91';

function b64(s: string): string {
  return btoa(String.fromCharCode(...new TextEncoder().encode(s)));
}

/** Every string reachable from `v` (own properties, frozen or not, enumerable or not). */
function strings(v: unknown, seen = new Set<unknown>()): string[] {
  if (typeof v === 'string') return [v];
  if (v === null || typeof v !== 'object' || seen.has(v)) return [];
  seen.add(v);
  return Reflect.ownKeys(v).flatMap((k) => [...(typeof k === 'string' ? [k] : []), ...strings((v as Record<PropertyKey, unknown>)[k], seen)]);
}

function account(env: Partial<Env> = {}): SessionAccount {
  const a = icloudSessionAccount(testConfig(env));
  if (a === null) throw new Error('expected a session account');
  return a;
}

describe('icloudSessionAccount(cfg)', () => {
  it('is the icloud account with today\'s logins, the secret NAME, the lease limit, overrides and writability', () => {
    const cfg = testConfig();
    const a = account();
    expect(a).toEqual({
      id: 'icloud', address: 'owner@icloud.com',
      imapUser: cfg.mail!.imapUser, smtpUser: cfg.mail!.smtpUser,
      secret: 'APPLE_APP_PASSWORD', maxLeases: cfg.imapMaxConnections, overrides: cfg.mailboxOverrides, writable: true,
    });
    expect(a.maxLeases).toBe(2);
    expect(Object.isFrozen(a)).toBe(true);
  });

  it('IMAP logs in as IMAP_USERNAME when set, SMTP always as MAIL_ADDRESS (the per-protocol users in the parsed config)', () => {
    for (const IMAP_USERNAME of ['owner.login', 'Other@Example.com']) {
      const cfg = testConfig({ IMAP_USERNAME });
      const a = account({ IMAP_USERNAME });
      expect(a.imapUser).toBe(cfg.mail!.imapUser);
      expect(a.smtpUser).toBe(cfg.mail!.smtpUser);
      expect(a.smtpUser).toBe('owner@icloud.com');
      expect(a.imapUser).not.toBe(a.smtpUser);
    }
    // Pinned literals (moved from the deleted credentials test): the default, the override, and never DAV_USERNAME.
    expect(account().imapUser).toBe('owner@icloud.com');
    expect(account({ IMAP_USERNAME: 'owner' }).imapUser).toBe('owner');
    expect(account({ IMAP_USERNAME: 'owner' }).smtpUser).toBe('owner@icloud.com');
    expect(account({ DAV_USERNAME: 'dav@example.org' }).imapUser).toBe('owner@icloud.com');
    expect(account({ DAV_USERNAME: 'dav@example.org' }).smtpUser).toBe('owner@icloud.com');
  });

  it('follows IMAP_MAX_CONNECTIONS and MAILBOX_OVERRIDES', () => {
    expect(account({ IMAP_MAX_CONNECTIONS: '3' }).maxLeases).toBe(3);
    expect(account({ IMAP_MAX_CONNECTIONS: '1' }).maxLeases).toBe(1);
    const overrides = account({ MAILBOX_OVERRIDES: '{"trash":"Bin","archive":"Old Mail"}' }).overrides;
    expect(overrides).toEqual({ trash: 'Bin', archive: 'Old Mail' });
    expect(overrides).toEqual(testConfig({ MAILBOX_OVERRIDES: '{"trash":"Bin","archive":"Old Mail"}' }).mailboxOverrides);
  });

  it('is writable while a mail write or send family is effective, read-only otherwise', () => {
    expect(account({ CAP_MAIL_WRITE: 'false' }).writable).toBe(true);
    expect(account({ CAP_MAIL_SEND: 'false' }).writable).toBe(true);
    expect(account({ CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false' }).writable).toBe(false);
  });

  it('is null when mail is not configured (the mail service answers disabled then, as today)', () => {
    expect(icloudSessionAccount(testConfig({ MAIL_ADDRESS: 'not-an-address' }))).toBeNull();
    // The other mail-config failures the removed credentials module's test listed (each made it answer disabled).
    expect(icloudSessionAccount(testConfig({ MAIL_ADDRESS: 'bad' }))).toBeNull();
    expect(icloudSessionAccount(testConfig({ MAIL_ADDRESS: undefined }))).toBeNull();
    expect(icloudSessionAccount(testConfig({ IMAP_USERNAME: 'a b' }))).toBeNull();
  });

  it('carries no secret value: neither the password nor any encoding of it, whatever the password', () => {
    for (const pw of [TEST_PASSWORD, OTHER_PASSWORD]) {
      const a = account({ APPLE_APP_PASSWORD: pw });
      const all = strings(a);
      expect(all).toContain('APPLE_APP_PASSWORD');
      const blob = `${all.join('\n')}\n${JSON.stringify(a)}`;
      for (const form of [pw, b64(pw), b64(`\u0000${a.imapUser}\u0000${pw}`), b64(`owner@example.com:${pw}`)]) expect(blob).not.toContain(form);
      // The same account whatever the password: nothing in it depends on the secret.
      expect(a).toEqual(account({ APPLE_APP_PASSWORD: 'yet-another-password-00' }));
    }
  });
});

describe('src/gateway/contract.ts', () => {
  it('is types only: no import, no runtime export', () => {
    const src = Object.values(import.meta.glob('/src/gateway/contract.ts', { query: '?raw', import: 'default', eager: true }))[0]!;
    expect(importsOf(stripSource(src).noComments)).toEqual([]);
    expect(Object.keys(contract)).toEqual([]);
  });

  it('the move result is plain data (amendment 3): pairs, not a Map', () => {
    const r: contract.ImapMoveResult = { method: 'copy', uidValidity: 7, newUids: [[5, 41], [7, 42]] };
    expect(JSON.parse(JSON.stringify(r))).toEqual(r);
    expect(structuredClone(r)).toEqual(r);
  });
});
