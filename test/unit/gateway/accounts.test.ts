// src/gateway/accounts.ts and src/gateway/contract.ts (GATEWAY-P4b plan §3; P4c plan §4 "Per-protocol usernames"). The
// icloud session account is read from the icloud MAIL BINDING of the typed model built for the same Config, which on
// the live worker is synthesized from that Config: so it is exactly the descriptor today's code derived from the Config
// (cfg.mail.imapUser and cfg.mail.smtpUser), proven here against a verbatim copy of the pre-P4c function over fixed and
// 2,000 seeded random environments. It names its secret without holding it, and carries no secret value anywhere.
// contract.ts is types only.
import { afterEach, describe, expect, it } from 'vitest';
import { __setGatewayConfigForTest, getGatewayConfigFor } from '../../../src/config/load';
import type { GatewayBinding } from '../../../src/config/schema';
import { parseConfig, type Config } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { secretPresent } from '../../../src/core/secrets';
import * as contract from '../../../src/gateway/contract';
import { icloudSessionAccount, type SessionAccount } from '../../../src/gateway/accounts';
import { withImapSession } from '../../../src/gateway/sessions/imap';
import { createMailService } from '../../../src/mail/service';
import { encodeMessageId } from '../../../src/core/ids';
import { TEST_PASSWORD, testConfig, testEnv } from '../../fakes/test-deps';
import { importsOf, stripSource } from '../../security/scan-lib';
import { randomEnvs, shippedEnv, standardEnv } from '../config/helpers';
import { caught, expectNoEgress, harness, imapLogin, logout, MOVE_CAPS, UV } from '../mail/helpers';

const OTHER_PASSWORD = 'zz-distinct-app-password-91';

afterEach(() => __setGatewayConfigForTest(null));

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

/** The env the standard test vars give with `over`, and the Config parsed from THAT env (as createTestDeps does). */
function depsOf(over: Partial<Env> = {}): { env: Env; cfg: Config } {
  const env = testEnv(over);
  return { env, cfg: parseConfig(env) };
}

function account(env: Partial<Env> = {}): SessionAccount {
  const a = icloudSessionAccount(depsOf(env));
  if (a === null) throw new Error('expected a session account');
  return a;
}

/**
 * THE ORACLE: the pre-P4c derivation, copied verbatim from `git show HEAD:src/gateway/accounts.ts` at the commit before
 * this change (a82fef5), only renamed. It must never be edited to follow the new code.
 */
function oracle(cfg: Config): SessionAccount | null {
  if (cfg.mail === null) return null;
  const e = cfg.effective;
  return Object.freeze({
    id: 'icloud',
    address: cfg.mail.address,
    imapUser: cfg.mail.imapUser,
    smtpUser: cfg.mail.smtpUser,
    secret: 'APPLE_APP_PASSWORD',
    maxLeases: cfg.imapMaxConnections,
    overrides: cfg.mailboxOverrides,
    writable: e['mail.write'] === true || e['mail.send'] === true,
  });
}

function icloudMailBinding(env: Env, cfg: Config): GatewayBinding | undefined {
  return getGatewayConfigFor(env, cfg).accounts.find((a) => a.id === 'icloud')?.services.mail;
}

describe('icloudSessionAccount(deps)', () => {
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
    expect(icloudSessionAccount(depsOf({ MAIL_ADDRESS: 'not-an-address' }))).toBeNull();
    // The other mail-config failures the removed credentials module's test listed (each made it answer disabled).
    expect(icloudSessionAccount(depsOf({ MAIL_ADDRESS: 'bad' }))).toBeNull();
    expect(icloudSessionAccount(depsOf({ MAIL_ADDRESS: undefined }))).toBeNull();
    expect(icloudSessionAccount(depsOf({ IMAP_USERNAME: 'a b' }))).toBeNull();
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

  it('pinned literals through the binding: IMAP and SMTP logins differ exactly where today\'s rules make them differ', () => {
    const { env, cfg } = depsOf({ IMAP_USERNAME: 'owner' });
    const b = icloudMailBinding(env, cfg)!;
    expect([b.connector, b.username, b.smtpUsername, b.secret]).toEqual(['icloud-mail', 'owner', 'owner@icloud.com', 'APPLE_APP_PASSWORD']);
    expect(icloudSessionAccount({ env, cfg })).toMatchObject({ imapUser: 'owner', smtpUser: 'owner@icloud.com' });
    const other = depsOf({ IMAP_USERNAME: 'Other@Example.com' });
    expect(icloudSessionAccount(other)).toMatchObject({ imapUser: 'other@example.com', smtpUser: 'owner@icloud.com' });
    // Equal logins: still two fields, both today's.
    const same = depsOf();
    expect(icloudMailBinding(same.env, same.cfg)).toMatchObject({ username: 'owner@icloud.com', smtpUsername: 'owner@icloud.com' });
    expect(icloudSessionAccount(same)).toMatchObject({ imapUser: 'owner@icloud.com', smtpUser: 'owner@icloud.com' });
  });
});

// ---------------------------------------------------------------------------------------------
// The equality matrix

const FIXED_OVERRIDES: readonly Partial<Env>[] = [
  {}, { IMAP_USERNAME: 'owner.login' }, { IMAP_USERNAME: 'Other@Example.com' }, { IMAP_USERNAME: 'owner' },
  { DAV_USERNAME: 'dav@example.org' }, { IMAP_MAX_CONNECTIONS: '3' }, { IMAP_MAX_CONNECTIONS: '1' }, { IMAP_MAX_CONNECTIONS: '9' },
  { MAILBOX_OVERRIDES: '{"trash":"Bin","archive":"Old Mail"}' }, { MAILBOX_OVERRIDES: '{"sent":"Outbox Archive"}' }, { MAILBOX_OVERRIDES: 'notjson' },
  { CAP_MAIL_WRITE: 'false' }, { CAP_MAIL_SEND: 'false' }, { CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false' },
  { CAP_MAIL_READ: 'false', CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false' },
  { MAIL_ADDRESS: 'not-an-address' }, { MAIL_ADDRESS: 'bad' }, { MAIL_ADDRESS: undefined }, { IMAP_USERNAME: 'a b' },
  { APPLE_APP_PASSWORD: OTHER_PASSWORD }, { APPLE_APP_PASSWORD: undefined }, { APPLE_APP_PASSWORD: '' },
  { APPLE_APP_PASSWORD: 12345 as unknown as string }, { IMAP_USERNAME: 'owner', APPLE_APP_PASSWORD: undefined },
  { MAIL_ADDRESS: 'x.y@me.com', IMAP_USERNAME: 'other@example.com', IMAP_MAX_CONNECTIONS: '3', MAILBOX_OVERRIDES: '{"drafts":"Entwürfe"}' },
];

function fixedEnvs(): Env[] {
  return [...FIXED_OVERRIDES.map((o) => testEnv(o)), shippedEnv(), shippedEnv({ IMAP_USERNAME: 'owner' }), standardEnv(),
    standardEnv({ IMAP_USERNAME: 'imap-login' }), shippedEnv({ APPLE_APP_PASSWORD: undefined })];
}

describe('equality matrix: the binding-derived descriptor IS the Config-derived one (pre-P4c oracle)', () => {
  it('over the fixed environments and 2,000 seeded random environments: deep-equal, null in exactly the same cases', () => {
    const n = { envs: 0, nulls: 0, fromBinding: 0, fallbackNoPassword: 0, differ: 0, overrides: 0, leases: new Set<number>(), notWritable: 0 };
    for (const env of [...fixedEnvs(), ...randomEnvs(2000)]) {
      n.envs++;
      const cfg = parseConfig(env);
      const got = icloudSessionAccount({ env, cfg });
      const want = oracle(cfg);
      expect(got).toStrictEqual(want);
      expect(got === null).toBe(want === null);
      const model = getGatewayConfigFor(env, cfg);
      expect(model.mode).toBe('synthesized');
      const b = icloudMailBinding(env, cfg);
      // The synthesis rule: the icloud mail binding exists exactly when mail is configured and the Apple password is set.
      expect(b !== undefined).toBe(cfg.mail !== null && cfg.hasApplePassword);
      if (got === null) { n.nulls++; continue; }
      expect(Object.isFrozen(got)).toBe(true);
      if (b === undefined) {
        // Today's descriptor with no binding: only when the password is missing, so the session answers a bare
        // `disabled` before anything (requireAccountSecret) whichever descriptor it gets; the fallback is today's anyway.
        expect(secretPresent(env, 'APPLE_APP_PASSWORD')).toBe(false);
        n.fallbackNoPassword++;
        continue;
      }
      // Read from the binding (not from a fallback): every field the binding carries is the one in the descriptor.
      n.fromBinding++;
      expect(b.connector).toBe('icloud-mail');
      expect(got.imapUser).toBe(b.username);
      expect(got.smtpUser).toBe(b.smtpUsername);
      expect(got.secret).toBe(b.secret);
      expect(got.maxLeases).toBe(b.settings.maxConnections);
      expect(got.overrides).toEqual(b.settings.mailboxOverrides);
      if (got.imapUser !== got.smtpUser) n.differ++;
      if (Object.keys(got.overrides).length > 0) n.overrides++;
      n.leases.add(got.maxLeases);
      if (!got.writable) n.notWritable++;
    }
    // Not vacuous.
    expect(n.envs).toBeGreaterThanOrEqual(2000 + FIXED_OVERRIDES.length);
    expect(n.nulls).toBeGreaterThan(100);
    expect(n.fromBinding).toBeGreaterThan(300);
    expect(n.fallbackNoPassword).toBeGreaterThan(50);
    expect(n.differ).toBeGreaterThan(100);
    expect(n.overrides).toBeGreaterThan(50);
    expect([...n.leases].sort()).toEqual([1, 2, 3]);
    expect(n.notWritable).toBeGreaterThan(10);
  });
});

// ---------------------------------------------------------------------------------------------
// When the model has no binding to read, and declared bindings

const TAGS = { personal: {} };
const DECLARED_USER = 'declared-login@icloud.com';

function icloudAccount(services: Record<string, unknown>, auth: Record<string, unknown> = { kind: 'password', username: DECLARED_USER, secret: 'APPLE_APP_PASSWORD' }) {
  return { id: 'icloud', label: 'iCloud', tags: ['personal'], address: 'owner@icloud.com', auth, services };
}

/** Literals under which the model offers no icloud mail binding (each with what the model must look like). */
const NO_BINDING: readonly (readonly [string, unknown | null, Error | null, (m: ReturnType<typeof getGatewayConfigFor>) => void])[] = [
  ['the model is invalid', { version: 99 }, null, (m) => expect(m.mode).toBe('invalid')],
  ['getGatewayConfigFor throws', null, new TypeError('forced'), () => undefined],
  ["declared with no accounts (legacyEnv 'off')", { version: 1, legacyEnv: 'off', tags: TAGS, accounts: [] },
    null, (m) => { expect(m.mode).toBe('declared'); expect(m.accounts).toEqual([]); }],
  ['declared with no icloud account', { version: 1, tags: TAGS, accounts: [
    { id: 'fastmail', label: 'F', tags: ['personal'], auth: { kind: 'password', username: 'u@fastmail.example', secret: 'APPLE_APP_PASSWORD' },
      services: { mail: { connector: 'icloud-mail' } } }] },
  null, (m) => { expect(m.mode).toBe('declared'); expect(m.accounts.map((a) => a.id)).toEqual(['fastmail']); }],
  ['declared icloud account without a mail binding', { version: 1, tags: TAGS, accounts: [icloudAccount({ calendar: { connector: 'icloud-calendar' } })] },
    null, (m) => { expect(Object.keys(m.accounts[0]!.services)).toEqual(['calendar']); }],
  ['declared icloud mail binding dropped by validation', { version: 1, tags: TAGS, accounts: [icloudAccount({ mail: { connector: 'icloud-mail', settings: { maxConnections: 9 } } })] },
    null, (m) => { expect(m.accounts[0]!.services.mail).toBeUndefined(); expect(m.issues.map((i) => i.code)).toContain('connector_settings_invalid'); }],
  ['declared icloud account whose only binding (contacts with a stray smtpUsername) was dropped',
    { version: 1, tags: TAGS, accounts: [icloudAccount({ contacts: { connector: 'icloud-contacts', auth: { smtpUsername: 'x@icloud.com' } } })] },
    null, (m) => { expect(m.accounts[0]!.services).toEqual({}); expect(m.issues.map((i) => i.code).filter((c) => c !== 'legacy_env_restricting')).toEqual(['config_invalid']); }],
];

describe('INTERIM fallback: no icloud mail binding in the model → today\'s Config-derived descriptor, so reads stay available', () => {
  it.each(NO_BINDING)('%s', (_label, literal, failWith, check) => {
    for (const over of [{}, { IMAP_USERNAME: 'owner' }, { IMAP_MAX_CONNECTIONS: '3', MAILBOX_OVERRIDES: '{"sent":"Outbox Archive"}' }] as Partial<Env>[]) {
      const { env, cfg } = depsOf(over);
      __setGatewayConfigForTest(literal, ...(failWith === null ? [] : [failWith]));
      if (failWith === null) {
        const m = getGatewayConfigFor(env, cfg);
        check(m);
        expect(m.accounts.find((a) => a.id === 'icloud')?.services.mail).toBeUndefined();
      } else {
        expect(() => getGatewayConfigFor(env, cfg)).toThrow(TypeError);
      }
      const got = icloudSessionAccount({ env, cfg });
      expect(got).toStrictEqual(oracle(cfg));
      expect(got).not.toBeNull();
      expect(Object.isFrozen(got)).toBe(true);
    }
  });

  it('synthesized with the password missing (no binding): today\'s descriptor, which the session answers with a bare disabled', () => {
    for (const pw of [undefined, '', 12345]) {
      const { env, cfg } = depsOf({ APPLE_APP_PASSWORD: pw as unknown as string });
      expect(getGatewayConfigFor(env, cfg).accounts.find((a) => a.id === 'icloud')!.services).toEqual({});
      expect(icloudSessionAccount({ env, cfg })).toStrictEqual(oracle(cfg));
    }
  });

  it.each([
    ['the model is invalid', { version: 99 }, null],
    ['getGatewayConfigFor throws', null, new TypeError('forced')],
    ['declared icloud account without a mail binding', { version: 1, tags: TAGS, accounts: [icloudAccount({ calendar: { connector: 'icloud-calendar' } })] }, null],
  ] as const)('a read session still logs in as today\'s IMAP user: %s', async (_label, literal, failWith) => {
    const h = await harness([[...imapLogin(MOVE_CAPS, 'owner'), ...logout('a2')]], { env: { IMAP_USERNAME: 'owner' } });
    __setGatewayConfigForTest(literal, ...(failWith === null ? [] : [failWith]));
    expect(await withImapSession(h.deps, h.sctx, icloudSessionAccount(h.deps), 'read', async () => 'ok')).toBe('ok');
    h.connector.assertDone();
  });
});

describe('declared icloud mail binding (differs from today by design: the declared binding is authoritative)', () => {
  it('a serviceable binding feeds the session: its logins, lease limit and overrides; address and writability from the Config', () => {
    const { env, cfg } = depsOf({ IMAP_USERNAME: 'owner', IMAP_MAX_CONNECTIONS: '3' });
    __setGatewayConfigForTest({ version: 1, tags: TAGS, accounts: [icloudAccount({ mail: { connector: 'icloud-mail', ops: { read: true, write: true },
      auth: { smtpUsername: 'declared-smtp@icloud.com' }, settings: { maxConnections: 1, mailboxOverrides: { archive: 'Old' } } } })] });
    expect(icloudSessionAccount({ env, cfg })).toStrictEqual({
      id: 'icloud', address: 'owner@icloud.com', imapUser: DECLARED_USER, smtpUser: 'declared-smtp@icloud.com',
      secret: 'APPLE_APP_PASSWORD', maxLeases: 1, overrides: { archive: 'Old' }, writable: true,
    });
    // No smtpUsername: SMTP uses the binding's username; no settings: the default lease limit (2) and no overrides.
    __setGatewayConfigForTest({ version: 1, tags: TAGS, accounts: [icloudAccount({ mail: { connector: 'icloud-mail', auth: { username: 'per-service' } } })] });
    expect(icloudSessionAccount({ env, cfg })).toMatchObject({ imapUser: 'per-service', smtpUser: 'per-service', maxLeases: 2, overrides: {} });
    // Writability stays the Config's.
    const ro = depsOf({ CAP_MAIL_WRITE: 'false', CAP_MAIL_SEND: 'false' });
    expect(icloudSessionAccount(ro)).toMatchObject({ imapUser: 'per-service', writable: false });
    // Mail not configured in the Config: null, as today, whatever the file declares.
    expect(icloudSessionAccount(depsOf({ MAIL_ADDRESS: undefined }))).toBeNull();
  });

  it('a read session logs in with the declared username', async () => {
    const h = await harness([[...imapLogin(MOVE_CAPS, DECLARED_USER), ...logout('a2')]]);
    __setGatewayConfigForTest({ version: 1, tags: TAGS, accounts: [icloudAccount({ mail: { connector: 'icloud-mail' } })] });
    expect(await withImapSession(h.deps, h.sctx, icloudSessionAccount(h.deps), 'read', async () => 'ok')).toBe('ok');
    h.connector.assertDone();
  });

  const M365_APP = { m365: { provider: 'microsoft', tenant: '00000000-0000-0000-0000-000000000000', clientId: '11111111-1111-1111-1111-111111111111', clientSecret: 'M365_CLIENT_SECRET' } };
  const UNSERVICEABLE = [
    ['a connector other than icloud-mail (imap with owner hosts)', { version: 1, tags: TAGS, accounts: [icloudAccount({ mail: { connector: 'imap', ops: { read: true, write: true },
      settings: { imapHost: 'imap.fastmail.com', smtpHost: 'smtp.fastmail.com' } } })] }, (b: GatewayBinding) => expect(b.connector).toBe('imap')],
    ['a secret other than the Apple app password', { version: 1, tags: TAGS, accounts: [icloudAccount({ mail: { connector: 'icloud-mail', ops: { read: true, write: true },
      auth: { secret: 'FASTMAIL_MAIL_PASSWORD' } } })] }, (b: GatewayBinding) => expect(b.secret).toBe('FASTMAIL_MAIL_PASSWORD')],
    ['no username (an OAuth binding on the icloud account)', { version: 1, tags: TAGS, oauthApps: M365_APP, accounts: [icloudAccount({ mail: { connector: 'graph-mail', ops: { read: true, write: true } } },
      { kind: 'oauth2', app: 'm365' })] }, (b: GatewayBinding) => expect([b.connector, b.username]).toEqual(['graph-mail', null])],
  ] as const;

  it.each(UNSERVICEABLE)('fails closed to null, and the mail tools see a bare disabled before any network or storage call: %s', async (_label, literal, check) => {
    const env = { FASTMAIL_MAIL_PASSWORD: 'fm-mail-secret', M365_CLIENT_SECRET: 'm365-secret' } as Partial<Env>;
    const h = await harness([], { env });
    __setGatewayConfigForTest(literal);
    const m = getGatewayConfigFor(h.env, h.cfg);
    expect(m.mode).toBe('declared');
    const b = m.accounts.find((a) => a.id === 'icloud')!.services.mail!;
    check(b);
    expect(icloudSessionAccount(h.deps)).toBeNull();
    const svc = createMailService(h.deps, h.sctx);
    const read = await caught(svc.search({ folder: 'inbox', limit: 20, includeSnippets: false }));
    expect([read.code, read.detail]).toEqual(['disabled', {}]);
    const write = await caught(svc.update({ ids: [encodeMessageId('INBOX', UV, 5)], markRead: true }));
    expect([write.code, write.detail]).toEqual(['disabled', {}]);
    expect(h.state.calls).toEqual([]);
    expectNoEgress(h);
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
