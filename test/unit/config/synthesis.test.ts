// Legacy-env synthesis (GATEWAY-DESIGN §7.5): with no accounts declared, the model says exactly what today's parsed
// Config says. The agreement property ties every capability family, the allowlist, the caps and the self addresses
// to the Config over the same seeded random environments as the equivalence test.
import { describe, expect, it } from 'vitest';
import { buildGatewayConfig, synthesizeFromLegacy } from '../../../src/config/load';
import shipped from '../../../src/config/pyramid.config';
import { QUOTA_ACTIONS, QUOTA_LIMIT_FIELDS, type CategoryId, type GatewayConfig, type OpClass } from '../../../src/config/schema';
import { FAMILIES, parseConfig, type Family } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { GMAIL_VARS, M365_VARS, randomEnvs, shippedEnv, standardEnv, STRONG_KEY } from './helpers';

const model = (env: Env, literal: unknown = shipped): GatewayConfig => buildGatewayConfig(literal, env, parseConfig(env));
const account = (m: { accounts: readonly { id: string }[] }, id: string) => m.accounts.find((a) => a.id === id) as GatewayConfig['accounts'][number] | undefined;

describe('the shipped config synthesizes the live worker', () => {
  it('the shipped vars: zero issues, one icloud account with mail, calendar and contacts, no m365 or gmail', () => {
    const m = model(shippedEnv());
    expect(m.issues).toEqual([]);
    expect(m.mode).toBe('synthesized');
    expect(m.accounts.map((a) => a.id)).toEqual(['icloud']);
    const icloud = account(m, 'icloud')!;
    expect(icloud).toMatchObject({ label: 'iCloud', tags: ['personal'], auth: { kind: 'password', secret: 'APPLE_APP_PASSWORD' } });
    expect(Object.keys(icloud.services)).toEqual(['mail', 'calendar', 'contacts']);
    expect(icloud.services.mail).toMatchObject({ connector: 'icloud-mail', ops: { read: true, write: true, send: true }, secret: 'APPLE_APP_PASSWORD' });
    expect(icloud.services.calendar).toMatchObject({ connector: 'icloud-calendar', ops: { read: true, write: true, send: false } });
    expect(icloud.services.contacts).toMatchObject({ connector: 'icloud-contacts', ops: { read: true, write: true, send: false } });
    // OUTBOUND_ALLOWLIST "" = nobody, exactly as today.
    expect(m.global.policy.outboundAllowlist).toEqual([]);
    expect(m.global.policy.outboundAllowlistInvalid).toBe(false);
    expect(m.oauthApps).toEqual({});
    expect(m.legacy).toBeNull();
    expect(Object.keys(m.tags).sort()).toEqual(['personal', 'work']);
  });

  it('is frozen plain data', () => {
    const m = model(standardEnv());
    expect(Object.isFrozen(m)).toBe(true);
    expect(Object.isFrozen(m.accounts[0]!.services.mail!.settings)).toBe(true);
    expect(JSON.parse(JSON.stringify(m))).toEqual(m);
  });
});

describe('synthesis cases', () => {
  it('the standard vars: address, aliases, per-service usernames and settings', () => {
    const icloud = account(model(standardEnv()), 'icloud')!;
    expect(icloud.address).toBe('owner@icloud.com');
    expect([...icloud.selfAliases].sort()).toEqual(['owner@example.com', 'owner@mac.com', 'owner@me.com']);
    expect(icloud.auth).toEqual({ kind: 'password', username: 'owner@icloud.com', secret: 'APPLE_APP_PASSWORD' });
    expect(icloud.services.mail!.username).toBe('owner@icloud.com');
    expect(icloud.services.mail!.settings).toEqual({ maxConnections: 2, mailboxOverrides: {} });
    expect(icloud.services.calendar!.username).toBe('owner@example.com');
    expect(icloud.services.contacts!.username).toBe('owner@example.com');
    expect(icloud.services.calendar!.settings).toEqual({ writableShared: [] });
  });

  it('differing IMAP and DAV usernames stay per service', () => {
    const icloud = account(model(standardEnv({ IMAP_USERNAME: 'imap-login' })), 'icloud')!;
    expect(icloud.auth).toMatchObject({ username: 'imap-login' });
    expect(icloud.services.mail!.username).toBe('imap-login');
    expect(icloud.services.calendar!.username).toBe('owner@example.com');
  });

  it('only a DAV identity: username falls back to the DAV user, no mail binding, address null', () => {
    const icloud = account(model(standardEnv({ MAIL_ADDRESS: undefined, CAP_MAIL_READ: undefined, CAP_MAIL_WRITE: undefined, CAP_MAIL_SEND: undefined })), 'icloud')!;
    expect(icloud.address).toBeNull();
    expect(icloud.auth).toMatchObject({ username: 'owner@example.com' });
    expect(icloud.services.mail).toBeUndefined();
    expect(icloud.selfAliases).toEqual(['owner@example.com']);
  });

  it('no Apple password: the account exists with no bindings; no identity: no account', () => {
    expect(account(model(standardEnv({ APPLE_APP_PASSWORD: undefined })), 'icloud')!.services).toEqual({});
    expect(model(standardEnv({ MAIL_ADDRESS: undefined, DAV_USERNAME: undefined })).accounts).toEqual([]);
  });

  it('switches drive ops; settings carry IMAP_MAX_CONNECTIONS and MAILBOX_OVERRIDES', () => {
    const icloud = account(model(standardEnv({ CAP_MAIL_SEND: 'false', CAP_CONTACTS_WRITE: 'nope', IMAP_MAX_CONNECTIONS: '3',
      MAILBOX_OVERRIDES: '{"sent":"Sent Items"}' })), 'icloud')!;
    expect(icloud.services.mail!.ops).toEqual({ read: true, write: true, send: false });
    expect(icloud.services.contacts!.ops).toEqual({ read: true, write: false, send: false });
    expect(icloud.services.mail!.settings).toEqual({ maxConnections: 3, mailboxOverrides: { sent: 'Sent Items' } });
  });

  it('CALENDAR_WRITE_SHARED k1 ids become k2.icloud ids (plain prefix rewrite)', () => {
    const icloud = account(model(standardEnv({ CALENDAR_WRITE_SHARED: 'k1.L2NhbC9hLw, k1.AAAA' })), 'icloud')!;
    expect(icloud.services.calendar!.settings).toEqual({ writableShared: ['k2.icloud.L2NhbC9hLw', 'k2.icloud.AAAA'] });
  });

  it('daily limits become the icloud account caps keyed by quota action; invalid is 0', () => {
    const icloud = account(model(standardEnv({ LIMIT_SEND_PER_DAY: '20', LIMIT_DELETES_PER_DAY: '1000', LIMIT_MAIL_TRASH_PER_DAY: '' })), 'icloud')!;
    expect(icloud.policy.dailyCaps).toEqual({ send: 20, deletes: 0 });
  });

  it('an invalid OUTBOUND_ALLOWLIST is marked invalid; absent means the mail address', () => {
    expect(model(standardEnv({ OUTBOUND_ALLOWLIST: 'a@b.example,,x' })).global.policy).toMatchObject({ outboundAllowlist: [], outboundAllowlistInvalid: true });
    expect(model(standardEnv({ OUTBOUND_ALLOWLIST: undefined })).global.policy.outboundAllowlist).toEqual(['owner@icloud.com']);
  });

  it('M365 configured: a work account with an OAuth app; the graph-mail binding only with the client secret', () => {
    const m = model(standardEnv({ ...M365_VARS, M365_CLIENT_SECRET: 's', LINKED_TOKEN_KEY: STRONG_KEY }));
    const m365 = account(m, 'm365')!;
    expect(m365).toMatchObject({ tags: ['work'], address: 'me@corp.example', auth: { kind: 'oauth2', app: 'm365' } });
    expect(m.oauthApps.m365).toEqual({ provider: 'microsoft', tenant: '00000000-0000-0000-0000-000000000000',
      clientId: '11111111-1111-1111-1111-111111111111', clientSecret: 'M365_CLIENT_SECRET' });
    expect(m365.services.mail).toMatchObject({ connector: 'graph-mail', ops: { read: true, write: false, send: false }, secret: 'M365_CLIENT_SECRET' });
    expect(m.linkedTokenKeyStrong).toBe(true);
    expect(m.issues).toEqual([]);
    expect(Object.keys(m.tags)).toContain('work');
    expect(account(model(standardEnv({ ...M365_VARS })), 'm365')!.services).toEqual({});
    expect(account(model(standardEnv({ ...M365_VARS, CAP_M365_MAIL_READ: 'false', M365_CLIENT_SECRET: 's' })), 'm365')!.services.mail!.ops.read).toBe(false);
  });

  it('Gmail configured; invalid linked variables synthesize nothing and raise nothing in the model', () => {
    const m = model(standardEnv({ ...GMAIL_VARS, GMAIL_CLIENT_SECRET: 's' }));
    expect(account(m, 'gmail')).toMatchObject({ tags: ['work'], auth: { kind: 'oauth2', app: 'gmail' }, services: { mail: { connector: 'gmail-mail' } } });
    expect(m.oauthApps.gmail).toEqual({ provider: 'google', clientId: GMAIL_VARS.GMAIL_CLIENT_ID, clientSecret: 'GMAIL_CLIENT_SECRET' });
    const bad = model(standardEnv({ ...M365_VARS, M365_TENANT_ID: 'common', GMAIL_ADDRESS: 'bad' }));
    expect(bad.accounts.map((a) => a.id)).toEqual(['icloud']);
    expect(bad.issues).toEqual([]);
  });

  it("legacyEnv 'off' synthesizes nothing (declared mode with no accounts)", () => {
    const m = model(standardEnv(), { version: 1, legacyEnv: 'off', tags: { personal: {} }, accounts: [] });
    expect(m.mode).toBe('declared');
    expect(m.accounts).toEqual([]);
    expect(m.legacy).not.toBeNull();
  });

  it('tags used by synthesis count as declared even when the file omits them', () => {
    const m = model(standardEnv({ ...M365_VARS }), { version: 1, tags: {}, accounts: [] });
    expect(m.tags).toEqual({ personal: { description: null, policy: null }, work: { description: null, policy: null } });
    expect(m.issues).toEqual([]);
  });

  it('a global allowlist in the file can only narrow the env allowlist', () => {
    const m = model(standardEnv(), { version: 1, tags: {}, accounts: [], global: { policy: { outboundAllowlist: ['friend@example.org', 'new@example.net'] } } });
    expect(m.global.policy.outboundAllowlist).toEqual(['friend@example.org']);
  });
});

const FAMILY_BINDING: Readonly<Record<Family, readonly [string, CategoryId, OpClass, boolean]>> = {
  'mail.read': ['icloud', 'mail', 'read', false], 'mail.write': ['icloud', 'mail', 'write', false], 'mail.send': ['icloud', 'mail', 'send', false],
  'calendar.read': ['icloud', 'calendar', 'read', false], 'calendar.write': ['icloud', 'calendar', 'write', false],
  'contacts.read': ['icloud', 'contacts', 'read', false], 'contacts.write': ['icloud', 'contacts', 'write', false],
  'm365.mail.read': ['m365', 'mail', 'read', true], 'gmail.mail.read': ['gmail', 'mail', 'read', true],
};

describe('agreement property over 2,000 seeded random environments', () => {
  it('families, allowlist, caps and self addresses agree with the parsed Config', () => {
    const counts: Record<string, number> = {};
    for (const env of randomEnvs(2000)) {
      const cfg = parseConfig(env);
      const syn = synthesizeFromLegacy(cfg);
      for (const f of FAMILIES) {
        const [id, cat, op, linked] = FAMILY_BINDING[f];
        const b = account(syn, id)?.services[cat];
        const on = b !== undefined && b.ops[op] && (!linked || syn.linkedTokenKeyStrong);
        expect(on, f).toBe(cfg.effective[f]);
        if (on) counts[f] = (counts[f] ?? 0) + 1;
      }
      expect(syn.outboundAllowlist).toEqual([...cfg.allowlist]);
      expect(syn.outboundAllowlistInvalid).toBe(cfg.problems.includes('allowlist_invalid'));
      const icloud = account(syn, 'icloud');
      if (icloud === undefined) {
        expect(cfg.mail === null && cfg.dav === null).toBe(true);
      } else {
        for (const a of QUOTA_ACTIONS) expect(icloud.policy.dailyCaps[a] ?? null, a).toBe(cfg.limits[QUOTA_LIMIT_FIELDS[a]]);
        const self = new Set([...(icloud.address === null ? [] : [icloud.address]), ...icloud.selfAliases]);
        expect([...self].sort()).toEqual([...cfg.selfAddresses].sort());
        expect(icloud.selfAliases.length + (icloud.address === null ? 0 : 1)).toBe(cfg.selfAddresses.size);
      }
      for (const id of ['m365', 'gmail'] as const) expect(account(syn, id) !== undefined).toBe(cfg.linked[id] !== null);
      // The whole model never reports an issue for a shipped-file synthesis.
      expect(buildGatewayConfig(shipped, env, cfg).issues).toEqual([]);
    }
    // Not vacuous: every family is on in some environment.
    for (const f of FAMILIES) expect(counts[f] ?? 0, f).toBeGreaterThan(5);
  });
});

describe('per-protocol usernames (P4c): the synthesized mail binding carries today\'s two logins', () => {
  it('pinned literals: username = the IMAP login, smtpUsername = the SMTP login (MAIL_ADDRESS), always set', () => {
    const differ = account(model(standardEnv({ IMAP_USERNAME: 'imap-login' })), 'icloud')!;
    expect(differ.services.mail).toMatchObject({ username: 'imap-login', smtpUsername: 'owner@icloud.com' });
    const same = account(model(standardEnv()), 'icloud')!;
    expect(same.services.mail).toMatchObject({ username: 'owner@icloud.com', smtpUsername: 'owner@icloud.com' });
    const addr = account(model(standardEnv({ IMAP_USERNAME: 'Other@Example.com' })), 'icloud')!;
    expect(addr.services.mail).toMatchObject({ username: 'other@example.com', smtpUsername: 'owner@icloud.com' });
    // Never DAV_USERNAME, and the DAV bindings carry no SMTP login.
    expect(same.services.calendar).toMatchObject({ username: 'owner@example.com', smtpUsername: null });
    expect(same.services.contacts).toMatchObject({ username: 'owner@example.com', smtpUsername: null });
  });

  it('the linked bindings carry no login at all', () => {
    const m = model(standardEnv({ ...M365_VARS, ...GMAIL_VARS, M365_CLIENT_SECRET: 's', GMAIL_CLIENT_SECRET: 's', LINKED_TOKEN_KEY: STRONG_KEY }));
    for (const id of ['m365', 'gmail']) expect(account(m, id)!.services.mail).toMatchObject({ username: null, smtpUsername: null });
  });

  it('over 2,000 seeded random environments: mail logins = cfg.mail.{imapUser,smtpUser}; DAV logins = cfg.dav.user (egress Basic auth still reads cfg.dav.user)', () => {
    const n = { mail: 0, differ: 0, dav: 0 };
    for (const env of [shippedEnv(), standardEnv(), standardEnv({ IMAP_USERNAME: 'imap-login' }), ...randomEnvs(2000)]) {
      const cfg = parseConfig(env);
      const m = buildGatewayConfig(shipped, env, cfg);
      const icloud = account(m, 'icloud');
      const mail = icloud?.services.mail;
      expect(mail !== undefined).toBe(cfg.mail !== null && cfg.hasApplePassword);
      if (mail !== undefined) {
        n.mail++;
        expect(mail.username).toBe(cfg.mail!.imapUser);
        expect(mail.smtpUsername).toBe(cfg.mail!.smtpUser);
        if (mail.username !== mail.smtpUsername) n.differ++;
      }
      for (const cat of ['calendar', 'contacts'] as const) {
        const b = icloud?.services[cat];
        expect(b !== undefined, cat).toBe(cfg.dav !== null && cfg.hasApplePassword);
        if (b === undefined) continue;
        // DAV Basic auth is built from cfg.dav.user in egress in this deploy; the binding must say the same login.
        expect(b.username, cat).toBe(cfg.dav!.user);
        expect(b.smtpUsername, cat).toBeNull();
        n.dav++;
      }
      for (const id of ['m365', 'gmail'] as const) {
        const b = account(m, id)?.services.mail;
        if (b !== undefined) expect([b.username, b.smtpUsername]).toEqual([null, null]);
      }
    }
    expect(n.mail).toBeGreaterThan(300);
    expect(n.differ).toBeGreaterThan(100);
    expect(n.dav).toBeGreaterThan(300);
  });
});
