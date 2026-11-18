// src/gateway/accounts.ts and src/gateway/contract.ts (GATEWAY-P4b plan §3; P4c plan §4 "Per-protocol usernames"). The
// icloud session account is read from the icloud MAIL BINDING of the typed model built for the same Config, which on
// the live worker is synthesized from that Config: so it is exactly the descriptor today's code derived from the Config
// (cfg.mail.imapUser and cfg.mail.smtpUser), proven here against a verbatim copy of the pre-P4c function over fixed and
// 2,000 seeded random environments. It names its secret without holding it, and carries no secret value anywhere.
// Since D4c-mail-1 there is no other source: with no icloud mail binding the account is null (the interim Config-derived
// fallback is removed), and every mail call answers before any storage or network call. contract.ts is types only.
import { afterEach, describe, expect, it } from 'vitest';
import { __setGatewayConfigForTest, getGatewayConfigFor } from '../../../src/config/load';
import type { GatewayBinding } from '../../../src/config/schema';
import { parseConfig, type Config } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { secretPresent } from '../../../src/core/secrets';
import * as contract from '../../../src/gateway/contract';
import { icloudSessionAccount, type SessionAccount } from '../../../src/gateway/accounts';
import { withImapSession } from '../../../src/gateway/sessions/imap';
import { createIcloudMailEntry as createMailService } from '../../../src/categories/mail/entry';
import { submitSmtp as submitMailSmtp, withImapSession as withMailSession } from '../../../src/mail/session';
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

describe('equality matrix: wherever a binding exists the descriptor IS the Config-derived one (pre-P4c oracle); no binding → null', () => {
  it('over the fixed environments and 2,000 seeded random environments: deep-equal with a binding, null without one', () => {
    const n = { envs: 0, nulls: 0, fromBinding: 0, formerFallbackNoPassword: 0, differ: 0, overrides: 0, leases: new Set<number>(), notWritable: 0 };
    for (const env of [...fixedEnvs(), ...randomEnvs(2000)]) {
      n.envs++;
      const cfg = parseConfig(env);
      const got = icloudSessionAccount({ env, cfg });
      const want = oracle(cfg);
      const model = getGatewayConfigFor(env, cfg);
      expect(model.mode).toBe('synthesized');
      const b = icloudMailBinding(env, cfg);
      // The synthesis rule: the icloud mail binding exists exactly when mail is configured and the Apple password is set.
      expect(b !== undefined).toBe(cfg.mail !== null && cfg.hasApplePassword);
      if (b === undefined) {
        expect(got).toBeNull();
        n.nulls++;
        if (want !== null) {
          // Formerly the interim fallback (the oracle's descriptor): only when the password is missing. Then no mail family
          // is effective (every mail tool answers a bare `disabled` at its family check), and a session given the old
          // descriptor answered the same bare `disabled` at requireAccountSecret as it now does for null.
          expect(secretPresent(env, 'APPLE_APP_PASSWORD')).toBe(false);
          expect([cfg.effective['mail.read'], cfg.effective['mail.write'], cfg.effective['mail.send']]).toEqual([false, false, false]);
          n.formerFallbackNoPassword++;
        }
        continue;
      }
      expect(got).toStrictEqual(want);
      expect(got).not.toBeNull();
      if (got === null) continue;
      expect(Object.isFrozen(got)).toBe(true);
      // Read from the binding: every field the binding carries is the one in the descriptor.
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
    expect(n.formerFallbackNoPassword).toBeGreaterThan(50);
    expect(n.differ).toBeGreaterThan(100);
    expect(n.overrides).toBeGreaterThan(50);
    expect([...n.leases].sort()).toEqual([1, 2, 3]);
    expect(n.notWritable).toBeGreaterThan(10);
  });

  it('the live shape (the shipped config, synthesized from the deployed vars) has a binding, so its descriptor is the oracle\'s', () => {
    for (const env of [shippedEnv(), shippedEnv({ IMAP_USERNAME: 'owner' })]) {
      const cfg = parseConfig(env);
      expect(getGatewayConfigFor(env, cfg).mode).toBe('synthesized');
      expect(icloudMailBinding(env, cfg)).toBeDefined();
      const got = icloudSessionAccount({ env, cfg });
      expect(got).not.toBeNull();
      expect(got).toStrictEqual(oracle(cfg));
    }
    // The one live-shaped case without a binding (the password secret missing): null now, and no mail family is effective.
    const env = shippedEnv({ APPLE_APP_PASSWORD: undefined });
    const cfg = parseConfig(env);
    expect(icloudMailBinding(env, cfg)).toBeUndefined();
    expect(icloudSessionAccount({ env, cfg })).toBeNull();
    expect([cfg.effective['mail.read'], cfg.effective['mail.write'], cfg.effective['mail.send']]).toEqual([false, false, false]);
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

/** The read and write calls a no-binding case is driven through (the real mail service and the session wrappers). */
async function mailCalls(h: Awaited<ReturnType<typeof harness>>): Promise<{ reads: [string, unknown][]; writes: [string, unknown][]; session: [string, unknown][] }> {
  const svc = createMailService(h.deps, h.sctx);
  const id = encodeMessageId('INBOX', UV, 5);
  const outcome = async (p: Promise<unknown>): Promise<[string, unknown]> => {
    const e = await caught(p);
    return [e.code, e.detail];
  };
  return {
    reads: [
      await outcome(svc.search({ folder: 'inbox', limit: 20, includeSnippets: false })),
      await outcome(svc.get(id, { maxChars: 20_000 })),
      await outcome(svc.listFolders()),
    ],
    writes: [
      await outcome(svc.update({ ids: [id], markRead: true })),
      await outcome(svc.update({ ids: [id], remove: true })),
      await outcome(svc.saveDraft({ to: ['friend@example.org'], subject: 's', body: 'b' })),
      await outcome(svc.send({ to: ['friend@example.org'], subject: 's', body: 'b' })),
    ],
    // The session wrappers themselves (what a read reaches; what a write reaches once past its policy).
    session: [
      await outcome(withMailSession(h.deps, h.sctx, 'read', async () => 'ok')),
      await outcome(withMailSession(h.deps, h.sctx, 'write', async () => 'ok')),
      await outcome(submitMailSmtp(h.deps, h.sctx, { from: 'owner@icloud.com', recipients: ['friend@example.org'],
        message: new TextEncoder().encode('Subject: s\r\n\r\nb\r\n'), messageIdHeader: '<a1b2c3@icloud.com>' })),
    ],
  };
}

const BARE_DISABLED: [string, unknown] = ['disabled', {}];
const POLICY_UNAVAILABLE: [string, unknown] = ['internal', { reason: 'policy_unavailable' }];

describe('no icloud mail binding in the model → no session account (the interim fallback is removed, D4c-mail-1)', () => {
  it.each(NO_BINDING)('%s: null, where the removed fallback gave the Config-derived descriptor', (_label, literal, failWith, check) => {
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
      expect(oracle(cfg)).not.toBeNull();   // the old derivation had an answer here: this IS the change
      expect(icloudSessionAccount({ env, cfg })).toBeNull();
    }
  });

  it('synthesized with the password missing (no binding): null, and no mail family is effective', () => {
    for (const pw of [undefined, '', 12345]) {
      const { env, cfg } = depsOf({ APPLE_APP_PASSWORD: pw as unknown as string });
      expect(getGatewayConfigFor(env, cfg).accounts.find((a) => a.id === 'icloud')!.services).toEqual({});
      expect(oracle(cfg)).not.toBeNull();
      expect(icloudSessionAccount({ env, cfg })).toBeNull();
      expect([cfg.effective['mail.read'], cfg.effective['mail.write'], cfg.effective['mail.send']]).toEqual([false, false, false]);
    }
  });

  it.each(NO_BINDING)('through the real mail service, %s: reads answer a bare disabled, writes internal{policy_unavailable} (as before); zero storage and network calls', async (_label, literal, failWith) => {
    const h = await harness([], { env: { IMAP_USERNAME: 'owner' } });
    __setGatewayConfigForTest(literal, ...(failWith === null ? [] : [failWith]));
    expect(icloudSessionAccount(h.deps)).toBeNull();
    const got = await mailCalls(h);
    expect(got.reads).toEqual([BARE_DISABLED, BARE_DISABLED, BARE_DISABLED]);
    // Writes and sends resolve the binding policy first, which has no binding either: unchanged by the fallback removal.
    expect(got.writes).toEqual([POLICY_UNAVAILABLE, POLICY_UNAVAILABLE, POLICY_UNAVAILABLE, POLICY_UNAVAILABLE]);
    expect(got.session).toEqual([BARE_DISABLED, BARE_DISABLED, BARE_DISABLED]);
    expect(h.state.calls).toEqual([]);
    expectNoEgress(h);
  });

  it('through the real mail service, synthesized with the password missing: reads and writes answer a bare disabled; zero storage and network calls', async () => {
    for (const pw of [undefined, '', 12345]) {
      const h = await harness([], { env: { APPLE_APP_PASSWORD: pw as unknown as string } });
      expect(icloudSessionAccount(h.deps)).toBeNull();
      const got = await mailCalls(h);
      expect(got.reads).toEqual([BARE_DISABLED, BARE_DISABLED, BARE_DISABLED]);
      expect(got.writes).toEqual([BARE_DISABLED, BARE_DISABLED, BARE_DISABLED, BARE_DISABLED]);
      expect(got.session).toEqual([BARE_DISABLED, BARE_DISABLED, BARE_DISABLED]);
      // The removed fallback's descriptor reached the same bare disabled at the same point (requireAccountSecret).
      const old = oracle(h.cfg);
      expect(old).not.toBeNull();
      for (const kind of ['read', 'write'] as const) {
        const e = await caught(withImapSession(h.deps, h.sctx, old, kind, async () => 'ok'));
        expect([e.code, e.detail]).toEqual(BARE_DISABLED);
      }
      expect(h.state.calls).toEqual([]);
      expectNoEgress(h);
    }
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

// =====================================================================================================================
// D6b: the bindings a grant sees (visibleBindings, opEnabled), their status (bindingStatus) and the accounts_list view
// (accountsListView). Synthetic grants (tag lists) over the design's worked example (§7.2) in declared mode, and the
// synthesized live shape. In D6b every live grant is `{tags: '*'}`; the filtering is proven here before D7a narrows it.
import { M365_VARS, STRONG_KEY, WORKED_EXAMPLE, WORKED_EXAMPLE_SECRETS, clone } from '../config/helpers';
import {
  accountsListView, bindingStatus, bindingStatuses, bindingStatusesWith, opEnabled, visibleBindings, type GrantView, type StatusReads,
  type VisibleBinding,
} from '../../../src/gateway/accounts';
import { FakeState } from '../../fakes/fake-state';

const ALL: GrantView = { tags: '*' };

function declared(literal: unknown = WORKED_EXAMPLE): { env: Env; cfg: Config } {
  const env = testEnv({ ...WORKED_EXAMPLE_SECRETS } as Partial<Env>);
  const cfg = parseConfig(env);
  __setGatewayConfigForTest(literal);
  expect(getGatewayConfigFor(env, cfg).mode).toBe('declared');
  return { env, cfg };
}

const keyOf = (vb: VisibleBinding): string => `${vb.account}/${vb.category}`;

describe('D6b visibleBindings', () => {
  it('a `*` grant sees every binding, in config order (accounts in file order; mail, calendar, contacts)', () => {
    const d = declared();
    expect(visibleBindings(d, ALL).map(keyOf)).toEqual([
      'icloud/mail', 'icloud/calendar', 'icloud/contacts', 'm365/mail', 'm365/calendar', 'gmail/mail', 'gmail/calendar', 'school/mail',
      'fastmail/mail', 'fastmail/calendar', 'fastmail/contacts',
    ]);
    expect(visibleBindings(d, ALL, 'mail').map(keyOf)).toEqual(['icloud/mail', 'm365/mail', 'gmail/mail', 'school/mail', 'fastmail/mail']);
    expect(visibleBindings(d, ALL, 'contacts').map(keyOf)).toEqual(['icloud/contacts', 'fastmail/contacts']);
  });

  it('a tag grant sees exactly the bindings sharing a tag (binding tags replace the account\'s)', () => {
    const d = declared();
    expect(visibleBindings(d, { tags: ['family'] }).map(keyOf)).toEqual(['icloud/calendar']);
    expect(visibleBindings(d, { tags: ['school'] }).map(keyOf)).toEqual(['school/mail']);
    expect(visibleBindings(d, { tags: ['work', 'school'] }).map(keyOf)).toEqual(['m365/mail', 'm365/calendar', 'school/mail']);
    expect(visibleBindings(d, { tags: ['finance'] }).map(keyOf)).toEqual(['fastmail/mail', 'fastmail/calendar', 'fastmail/contacts']);
    expect(visibleBindings(d, { tags: [] })).toEqual([]);
    expect(visibleBindings(d, { tags: ['nope'] })).toEqual([]);
    expect(visibleBindings(d, { tags: 'all' as unknown as '*' })).toEqual([]);
  });

  it('carries label, tags, address and the binding from the model; frozen', () => {
    const d = declared();
    const cal = visibleBindings(d, ALL, 'calendar')[0]!;
    expect(cal).toMatchObject({ account: 'icloud', label: 'Personal iCloud', tags: ['personal', 'family'], address: 'me@example.com', category: 'calendar' });
    expect(cal.binding.connector).toBe('icloud-calendar');
    expect(Object.isFrozen(cal)).toBe(true);
    expect(Object.isFrozen(cal.ops)).toBe(true);
  });

  it('ops = configured op ∧ policy (read-only turns writes off; draft-only keeps send) ∧ the legacy family (fail closed)', () => {
    const d = declared();
    const e = d.cfg.effective;
    const by = new Map(visibleBindings(d, ALL).map((vb) => [keyOf(vb), vb]));
    expect(e['mail.read'] && e['mail.write'] && e['mail.send'] && e['calendar.write'] && e['contacts.write']).toBe(true);
    expect(by.get('icloud/mail')!.ops).toEqual({ read: true, write: true, send: true });
    expect(by.get('icloud/calendar')!.ops).toEqual({ read: true, write: true, send: false });
    expect(by.get('icloud/contacts')!.ops).toEqual({ read: true, write: true, send: false });
    // graph-mail: read only through m365.mail.read; its configured write and send have no legacy family → off.
    expect(by.get('m365/mail')!.ops).toEqual({ read: e['m365.mail.read'], write: false, send: false });
    expect(by.get('gmail/mail')!.ops).toEqual({ read: e['gmail.mail.read'], write: false, send: false });
    // Connectors with no legacy family (graph-calendar, google-calendar, imap, caldav, carddav): every op off.
    for (const k of ['m365/calendar', 'gmail/calendar', 'fastmail/mail', 'fastmail/calendar', 'fastmail/contacts']) {
      expect(by.get(k)!.ops, k).toEqual({ read: false, write: false, send: false });
    }
    expect(by.get('school/mail')!.readOnly).toBe(true);
    expect(by.get('fastmail/mail')!.draftOnly).toBe(true);
    expect(by.get('icloud/mail')!.readOnly).toBe(false);
  });

  it('a read-only tag turns write and send off; draft-only keeps them', () => {
    const lit = clone(WORKED_EXAMPLE) as unknown as { accounts: { id: string; tags: string[] }[] };
    lit.accounts[0]!.tags = ['personal', 'school'];
    const d = declared(lit);
    const mail = visibleBindings(d, ALL, 'mail')[0]!;
    expect(mail.readOnly).toBe(true);
    expect(mail.ops).toEqual({ read: true, write: false, send: false });
    lit.accounts[0]!.tags = ['personal', 'finance'];
    const d2 = declared(lit);
    const mail2 = visibleBindings(d2, ALL, 'mail')[0]!;
    expect(mail2.draftOnly).toBe(true);
    expect(mail2.ops).toEqual({ read: true, write: true, send: true });
  });

  it('a capability family switched off turns that op off for the icloud binding', () => {
    const env = testEnv({ ...WORKED_EXAMPLE_SECRETS, CAP_MAIL_SEND: 'false' } as Partial<Env>);
    const cfg = parseConfig(env);
    __setGatewayConfigForTest(WORKED_EXAMPLE);
    expect(visibleBindings({ env, cfg }, ALL, 'mail')[0]!.ops.send).toBe(false);
  });

  it('fails closed: a throwing or invalid model gives no binding at all', () => {
    const env = testEnv();
    const cfg = parseConfig(env);
    __setGatewayConfigForTest(null, new Error('boom'));
    expect(visibleBindings({ env, cfg }, ALL)).toEqual([]);
    __setGatewayConfigForTest({ version: 99 });
    expect(visibleBindings({ env, cfg }, ALL)).toEqual([]);
  });

  it('the synthesized live shape: icloud mail, calendar and contacts, tag personal, label iCloud', () => {
    const env = testEnv();
    const cfg = parseConfig(env);
    const vbs = visibleBindings({ env, cfg }, ALL);
    expect(vbs.map(keyOf)).toEqual(['icloud/mail', 'icloud/calendar', 'icloud/contacts']);
    for (const vb of vbs) expect(vb).toMatchObject({ label: 'iCloud', tags: ['personal'], address: 'owner@icloud.com' });
  });
});

describe('D6b opEnabled', () => {
  const vb = (ops: unknown): VisibleBinding => ({ ops } as unknown as VisibleBinding);
  it('true only for an own op that is exactly true', () => {
    expect(opEnabled(vb({ read: true, write: false, send: false }), 'read')).toBe(true);
    expect(opEnabled(vb({ read: true, write: false, send: false }), 'write')).toBe(false);
    expect(opEnabled(vb({ read: 1, write: 'true', send: false }), 'read')).toBe(false);
    expect(opEnabled(vb({ read: true }), 'write')).toBe(false);
    expect(opEnabled(vb(Object.create({ read: true }) as object), 'read')).toBe(false);
    expect(opEnabled(vb({ read: true }), 'toString' as 'read')).toBe(false);
    expect(opEnabled(null as unknown as VisibleBinding, 'read')).toBe(false);
    expect(opEnabled(vb(null), 'read')).toBe(false);
  });
});

describe('D6b bindingStatus and accountsListView', () => {
  const caps = (c: string): readonly string[] => [`cap:${c}`];

  it('icloud: ok, or circuit_open while the breaker is open', async () => {
    const env = testEnv();
    const cfg = parseConfig(env);
    const state = new FakeState();
    const [mail] = visibleBindings({ env, cfg }, ALL, 'mail');
    expect(await bindingStatus({ env, cfg, state }, mail!)).toBe('ok');
    state.circuit = { open: true, consecutiveFailures: 3, openedAt: 1 };
    expect(await bindingStatus({ env, cfg, state }, mail!)).toBe('circuit_open');
  });

  it('linked mail: not_linked until linked, ok once linked, config_problem without a strong LINKED_TOKEN_KEY', async () => {
    const vars = { ...M365_VARS, M365_CLIENT_SECRET: 'm365-secret-value' } as Partial<Env>;
    const env = testEnv({ ...vars, LINKED_TOKEN_KEY: STRONG_KEY } as Partial<Env>);
    const cfg = parseConfig(env);
    const state = new FakeState();
    const m365 = visibleBindings({ env, cfg }, ALL, 'mail').find((v) => v.account === 'm365')!;
    expect(m365.binding.connector).toBe('graph-mail');
    expect(await bindingStatus({ env, cfg, state }, m365)).toBe('not_linked');
    // A legacy `linked_accounts` row is never read (owner decision 24): still not linked.
    state.linked.set('m365', { provider: 'm365', address: 'me@corp.example', linkId: 'L1', linkedAt: 1, updatedAt: 1, sealed: 's1.x' });
    expect(await bindingStatus({ env, cfg, state }, m365)).toBe('not_linked');
    // A link in `links` (the store account_info read before D6b) makes it ok.
    await state.linkPut('m365', 'microsoft', 'me@corp.example', `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`, ['mail.read']);
    expect(await bindingStatus({ env, cfg, state }, m365)).toBe('ok');
    const weakEnv = testEnv(vars);
    const weakCfg = parseConfig(weakEnv);
    const weak = visibleBindings({ env: weakEnv, cfg: weakCfg }, ALL, 'mail').find((v) => v.account === 'm365');
    if (weak !== undefined) expect(await bindingStatus({ env: weakEnv, cfg: weakCfg, state }, weak)).toBe('config_problem');
  });

  it('bindingStatusesWith: statuses from reads the caller supplies (no state object), each read asked only when needed; bindingStatuses is the same', async () => {
    const vars = { ...M365_VARS, M365_CLIENT_SECRET: 'm365-secret-value' } as Partial<Env>;
    const env = testEnv({ ...vars, LINKED_TOKEN_KEY: STRONG_KEY } as Partial<Env>);
    const cfg = parseConfig(env);
    const vbs = visibleBindings({ env, cfg }, ALL);
    const calls = { circuit: 0, linked: 0 };
    const reads = (open: boolean, linked: string[]): StatusReads => ({
      circuitOpen: async () => { calls.circuit++; return open; },
      linked: async () => { calls.linked++; return new Set(linked); },
    });
    const closed = await bindingStatusesWith({ env, cfg }, vbs, reads(false, []));
    const statusOf = (r: (string | null)[], account: string, category: string): string | null => r[vbs.findIndex((v) => v.account === account && v.category === category)] ?? null;
    expect(statusOf(closed, 'icloud', 'mail')).toBe('ok');
    expect(statusOf(closed, 'm365', 'mail')).toBe('not_linked');
    // Each read is made through the object the caller passed, once per binding that needs it (the caller's one-shot wrapper shares it).
    expect(calls.circuit).toBe(vbs.filter((v) => v.account === 'icloud').length);
    expect(calls.linked).toBe(vbs.filter((v) => v.binding.connector === 'graph-mail' || v.binding.connector === 'gmail-mail').length);
    expect(statusOf(await bindingStatusesWith({ env, cfg }, vbs, reads(true, ['m365'])), 'icloud', 'mail')).toBe('circuit_open');
    expect(statusOf(await bindingStatusesWith({ env, cfg }, vbs, reads(false, ['m365'])), 'm365', 'mail')).toBe('ok');
    // A read that fails marks only the bindings that needed it as null (could not be worked out), the rest keep their status.
    const broken = await bindingStatusesWith({ env, cfg }, vbs, { ...reads(false, []), linked: async () => { throw new Error('down'); } });
    expect(statusOf(broken, 'm365', 'mail')).toBeNull();
    expect(statusOf(broken, 'icloud', 'mail')).toBe('ok');
    // bindingStatuses (the state-object form) answers exactly the same.
    const state = new FakeState();
    await state.linkPut('m365', 'microsoft', 'me@corp.example', `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`, ['mail.read']);
    expect(await bindingStatuses({ env, cfg, state }, vbs)).toEqual(await bindingStatusesWith({ env, cfg }, vbs, reads(false, ['m365'])));
  });

  it('a binding whose policy cannot be resolved is config_problem', async () => {
    const env = testEnv();
    const cfg = parseConfig(env);
    const [mail] = visibleBindings({ env, cfg }, ALL, 'mail');
    const forged = { ...mail!, account: 'nobody' } as VisibleBinding;
    expect(await bindingStatus({ env, cfg, state: new FakeState() }, forged)).toBe('config_problem');
  });

  it('the D§9.3 shape for the synthesized account; a category filter; the breaker shows on the account and each category', async () => {
    const env = testEnv();
    const cfg = parseConfig(env);
    const state = new FakeState();
    expect(await accountsListView({ env, cfg, state }, ALL, undefined, caps)).toEqual({
      accounts: [{
        account: 'icloud', label: 'iCloud', status: 'ok', categories: {
          mail: { tags: ['personal'], connector: 'icloud-mail', access: 'read-write-send', capabilities: ['cap:icloud-mail'] },
          calendar: { tags: ['personal'], connector: 'icloud-calendar', access: 'read-write', capabilities: ['cap:icloud-calendar'] },
          contacts: { tags: ['personal'], connector: 'icloud-contacts', access: 'read-write', capabilities: ['cap:icloud-contacts'] },
        },
      }],
      tags: ['personal'],
    });
    expect(Object.keys((await accountsListView({ env, cfg, state }, ALL, 'calendar', caps)).accounts[0]!.categories)).toEqual(['calendar']);
    state.circuit = { open: true, consecutiveFailures: 3, openedAt: 1 };
    const v = await accountsListView({ env, cfg, state }, ALL, 'mail', caps);
    expect(v.accounts[0]!.status).toBe('circuit_open');
    expect(v.accounts[0]!.categories.mail!.status).toBe('circuit_open');
    // The breaker is read once per view, not once per binding.
    const before = state.callCount('getControl');
    await accountsListView({ env, cfg, state }, ALL, undefined, caps);
    expect(state.callCount('getControl') - before).toBe(1);
  });

  it('only what the grant sees: accounts, categories and tags; access after policy (read-only, draft)', async () => {
    const lit = clone(WORKED_EXAMPLE) as unknown as { accounts: { id: string; tags: string[] }[] };
    lit.accounts[0]!.tags = ['personal', 'finance'];
    const d = declared(lit);
    const state = new FakeState();
    const v = await accountsListView({ ...d, state }, { tags: ['finance'] }, undefined, caps);
    expect(v.accounts.map((a) => a.account)).toEqual(['icloud', 'fastmail']);
    expect(Object.keys(v.accounts[0]!.categories)).toEqual(['mail', 'contacts']);   // the calendar's own tags exclude finance
    expect(v.accounts[0]!.categories.mail!.access).toBe('read-write-draft');
    expect(v.tags).toEqual(['finance', 'personal']);
    const school = await accountsListView({ ...d, state }, { tags: ['school'] }, undefined, caps);
    expect(school.accounts.map((a) => a.account)).toEqual(['school']);
    expect(school.accounts[0]!.categories.mail!.access).toBe('read-only');
    expect(school.tags).toEqual(['school']);
    const none = await accountsListView({ ...d, state }, { tags: ['nope'] }, undefined, caps);
    expect(none).toEqual({ accounts: [], tags: [] });
  });
});
