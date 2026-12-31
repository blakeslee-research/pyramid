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
import {
  FORMER_LINKED_VARS, STRONG_KEY, WORKED_EXAMPLE, WORKED_EXAMPLE_SECRETS, clone, panelAccount, panelApps, panelDoc, panelSnapshot,
} from '../config/helpers';
import {
  accountDeps, accountKindOf, accountsListView, bindingDetailsWith, bindingStatus, bindingStatuses, bindingStatusesWith, isProviderBinding, opEnabled,
  providerStatusHint, restAccountOf, restStatusHint, sessionAccountOf, visibleBindings, type GrantView, type StatusReads, type VisibleBinding,
} from '../../../src/gateway/accounts';
import { accountConfig, withSettings } from '../../../src/core/config';
import { BridgeError } from '../../../src/core/errors';
import { ICLOUD_PANEL_LOGIN } from '../../../src/core/provider-endpoints';
import type { ProviderAccountDef } from '../../../src/settings/provider-doc';
import { PROVIDER_DAV, providerDef } from '../../fakes/fake-providers';
import { createTestDeps } from '../../fakes/test-deps';
import type { AccountHealth, LinkInfo } from '../../../src/core/state';
import type { PanelAccount } from '../../../src/settings/doc';
import { FakeClock, FakeState } from '../../fakes/fake-state';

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
    // graph-mail / gmail-mail: through the provider family (m365.mail.read / gmail.mail.read), which only panel accounts turn on
    // (Run 2 S2): a config-file Google or Microsoft account has every op off.
    expect(e['m365.mail.read'] || e['gmail.mail.read']).toBe(false);
    expect(by.get('m365/mail')!.ops).toEqual({ read: false, write: false, send: false });
    expect(by.get('gmail/mail')!.ops).toEqual({ read: false, write: false, send: false });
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

// ---------------------------------------------------------------------------------------------------------------------
// Run 2 S2: Google and Microsoft accounts declared through stored settings (the M365_* / GMAIL_* variables configure nothing)

const GRAPH = 'https://graph.microsoft.com/';
const GMAILS = 'https://www.googleapis.com/auth/';
const MS_READ = ['openid', 'profile', 'offline_access', `${GRAPH}User.Read`, `${GRAPH}Mail.Read`];
const MS_WRITE = ['openid', 'profile', 'offline_access', `${GRAPH}User.Read`, `${GRAPH}Mail.ReadWrite`];
const MS_SEND = [...MS_WRITE, `${GRAPH}Mail.Send`];
const G_READ = ['openid', `${GMAILS}gmail.readonly`];
const G_WRITE = ['openid', `${GMAILS}gmail.modify`];
const SEALED = `s1.${'A'.repeat(16)}.${'B'.repeat(40)}`;
const READ_ONLY_OPS = { read: true, write: false, send: false };

/** testEnv (CAP_MAIL_* on) with a strong LINKED_TOKEN_KEY unless `weak`, and `accounts` declared on the panel (apps `ms`, `google`). */
async function panelWorld(accounts: PanelAccount[], o: { weak?: boolean; env?: Record<string, string> } = {}): Promise<{ env: Env; cfg: Config }> {
  const env = testEnv({ ...(o.weak === true ? {} : { LINKED_TOKEN_KEY: STRONG_KEY }), ...(o.env ?? {}) } as Partial<Env>);
  const cfg = withSettings(parseConfig(env), panelSnapshot(panelDoc({ apps: await panelApps(), accounts })));
  return { env, cfg };
}

const bindingOf = (d: { env: Env; cfg: Config }, account: string): VisibleBinding =>
  visibleBindings(d, ALL, 'mail').find((v) => v.account === account)!;

/** StatusReads over a FakeState (what bindingStatuses builds). */
const readsOf = (state: FakeState): StatusReads => ({
  circuitOpen: async () => (await state.getControl()).circuit.open === true,
  links: () => state.linkList(),
  health: (accounts) => state.healthFor([...accounts]),
});

describe('Run 2 S2: Google and Microsoft accounts from stored settings (visibleBindings)', () => {
  it('the former M365_* / GMAIL_* variables give no account; the panel declares any number per provider, in document order', async () => {
    const old = testEnv({ ...FORMER_LINKED_VARS, LINKED_TOKEN_KEY: STRONG_KEY } as Partial<Env>);
    expect(visibleBindings({ env: old, cfg: parseConfig(old) }, ALL).map(keyOf)).toEqual(['icloud/mail', 'icloud/calendar', 'icloud/contacts']);
    const d = await panelWorld([panelAccount('work', 'ms'), panelAccount('school-2', 'ms'), panelAccount('home-g', 'google'), panelAccount('lab', 'google')]);
    expect(visibleBindings(d, ALL).map(keyOf)).toEqual(['icloud/mail', 'icloud/calendar', 'icloud/contacts', 'work/mail', 'school-2/mail', 'home-g/mail', 'lab/mail']);
    expect(bindingOf(d, 'work').binding.connector).toBe('graph-mail');
    expect(bindingOf(d, 'lab').binding.connector).toBe('gmail-mail');
    expect(bindingOf(d, 'work').tags).toEqual(['work']);
  });

  it('ops = switch ∧ connector ∧ policy ∧ the provider family, and CAP_MAIL_WRITE / CAP_MAIL_SEND as ceilings', async () => {
    const d = await panelWorld([
      panelAccount('all', 'ms'), panelAccount('ro', 'ms', { readOnly: true }), panelAccount('draft', 'google', { draftOnly: true }),
      panelAccount('reader', 'google', { ops: READ_ONLY_OPS }), panelAccount('off', 'ms', { enabled: false }),
    ]);
    expect(bindingOf(d, 'all').ops).toEqual({ read: true, write: true, send: true });
    expect(bindingOf(d, 'ro').ops).toEqual({ read: true, write: false, send: false });
    expect(bindingOf(d, 'ro').readOnly).toBe(true);
    expect(bindingOf(d, 'draft').ops).toEqual({ read: true, write: true, send: true });
    expect(bindingOf(d, 'draft').draftOnly).toBe(true);
    expect(bindingOf(d, 'reader').ops).toEqual(READ_ONLY_OPS);
    // A switched-off account has no binding at all.
    expect(visibleBindings(d, ALL).some((v) => v.account === 'off')).toBe(false);
    // The deployment's mail switches stay ceilings for every mail account.
    const noSend = await panelWorld([panelAccount('all', 'ms')], { env: { CAP_MAIL_SEND: 'false' } });
    expect(bindingOf(noSend, 'all').ops).toEqual({ read: true, write: true, send: false });
    const noWrite = await panelWorld([panelAccount('all', 'google')], { env: { CAP_MAIL_WRITE: 'false' } });
    expect(bindingOf(noWrite, 'all').ops).toEqual({ read: true, write: false, send: true });
    const noRead = await panelWorld([panelAccount('all', 'google')], { env: { CAP_MAIL_READ: 'false' } });
    expect(bindingOf(noRead, 'all').ops).toEqual({ read: false, write: false, send: false });
    // Without a strong LINKED_TOKEN_KEY the provider family is off: every op.
    const weak = await panelWorld([panelAccount('all', 'ms')], { weak: true });
    expect(bindingOf(weak, 'all').ops).toEqual({ read: false, write: false, send: false });
  });

  it('accountKindOf: the kind is the mail binding\'s provider, never the account name', async () => {
    const d = await panelWorld([panelAccount('gmail', 'ms'), panelAccount('m365', 'google'), panelAccount('work', 'ms')]);
    const kindOf = accountKindOf(visibleBindings(d, ALL));
    expect(kindOf('icloud')).toBe('icloud');
    expect(kindOf('gmail')).toBe('m365');
    expect(kindOf('m365')).toBe('gmail');
    expect(kindOf('work')).toBe('m365');
    expect(kindOf('nobody')).toBeNull();
    // Calendar and contacts bindings give no mail kind.
    expect(accountKindOf(visibleBindings(d, ALL, 'calendar'))('icloud')).toBeNull();
  });

  it('restAccountOf: the account\'s panel app as OAuth uses it; null for iCloud, unknown accounts and file apps', async () => {
    const d = await panelWorld([panelAccount('work', 'ms')]);
    const model = getGatewayConfigFor(d.env, d.cfg);
    expect(restAccountOf(model, 'work')).toEqual({ account: 'work', kind: 'm365', app: { id: 'ms', provider: 'microsoft', clientId: '11111111-1111-1111-1111-111111111111', authority: 'common' } });
    expect(restAccountOf(model, 'icloud')).toBeNull();
    expect(restAccountOf(model, 'nobody')).toBeNull();
    const file = declared();
    expect(restAccountOf(getGatewayConfigFor(file.env, file.cfg), 'm365')).toBeNull();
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

  it('Google and Microsoft: not_linked until signed in, ok once signed in, config_problem without a strong LINKED_TOKEN_KEY', async () => {
    const d = await panelWorld([panelAccount('m365', 'ms', { ops: READ_ONLY_OPS })]);
    const state = new FakeState();
    const m365 = bindingOf(d, 'm365');
    expect(m365.binding.connector).toBe('graph-mail');
    expect(await bindingStatus({ ...d, state }, m365)).toBe('not_linked');
    // A legacy `linked_accounts` row is never read (owner decision 24): still not linked.
    state.linked.set('m365', { provider: 'm365', address: 'me@corp.example', linkId: 'L1', linkedAt: 1, updatedAt: 1, sealed: 's1.x' });
    expect(await bindingStatus({ ...d, state }, m365)).toBe('not_linked');
    // A sign-in in `links` makes it ok.
    await state.linkPut('m365', 'microsoft', 'me@corp.example', SEALED, MS_READ);
    expect(await bindingStatus({ ...d, state }, m365)).toBe('ok');
    // The same document without a strong key: the binding is visible (every op off) and config_problem.
    const weak = await panelWorld([panelAccount('m365', 'ms', { ops: READ_ONLY_OPS })], { weak: true });
    expect(await bindingStatus({ ...weak, state }, bindingOf(weak, 'm365'))).toBe('config_problem');
  });

  it('Google and Microsoft statuses, first match wins: relink_required, insufficient_scope, ok; the over-scoped sign-in is only reported', async () => {
    const state = new FakeState();
    const status = async (acct: PanelAccount, link: { provider?: 'microsoft' | 'google'; scopes: string[] } | null): Promise<string> => {
      const d = await panelWorld([acct]);
      const s = new FakeState();
      if (link !== null) await s.linkPut(acct.id, link.provider ?? (acct.app === 'ms' ? 'microsoft' : 'google'), 'me@corp.example', SEALED, link.scopes);
      return bindingStatus({ ...d, state: s }, bindingOf(d, acct.id));
    };
    const ms = (over: Partial<PanelAccount> = {}): PanelAccount => panelAccount('work', 'ms', over);
    const g = (over: Partial<PanelAccount> = {}): PanelAccount => panelAccount('home', 'google', over);
    // relink_required: the row names the other provider, or holds a scope outside the known universe.
    expect(await status(ms({ ops: READ_ONLY_OPS }), { provider: 'google', scopes: G_READ })).toBe('relink_required');
    expect(await status(ms({ ops: READ_ONLY_OPS }), { scopes: [...MS_READ, `${GRAPH}Files.Read`] })).toBe('relink_required');
    expect(await status(g({ ops: READ_ONLY_OPS }), { scopes: [...G_READ, 'https://mail.google.com/'] })).toBe('relink_required');
    // insufficient_scope: a write switch on a read sign-in; a send without Mail.Send (draft-only off); a read switch whose scope is gone.
    expect(await status(ms({ ops: { read: true, write: true, send: false } }), { scopes: MS_READ })).toBe('insufficient_scope');
    expect(await status(ms(), { scopes: MS_WRITE })).toBe('insufficient_scope');
    expect(await status(g({ ops: { read: true, write: false, send: true } }), { scopes: G_READ })).toBe('insufficient_scope');
    expect(await status(ms({ ops: READ_ONLY_OPS }), { scopes: ['openid', 'profile', 'offline_access', `${GRAPH}User.Read`] })).toBe('insufficient_scope');
    // ok: Microsoft draft-only by design holds no Mail.Send (structural); Google's gmail.modify covers sending.
    expect(await status(ms({ draftOnly: true }), { scopes: MS_WRITE })).toBe('ok');
    expect(await status(ms(), { scopes: MS_SEND })).toBe('ok');
    expect(await status(g(), { scopes: G_WRITE })).toBe('ok');
    // A read-only switch with a write sign-in is ok (the sign-in is kept; the switches hold every call) and reported as over-scoped.
    expect(await status(ms({ ops: READ_ONLY_OPS }), { scopes: MS_SEND })).toBe('ok');
    const d = await panelWorld([ms({ ops: READ_ONLY_OPS }), g({ readOnly: true })]);
    await state.linkPut('work', 'microsoft', 'boss@work.example', SEALED, MS_SEND);
    await state.linkPut('home', 'google', 'me@gmail.example', SEALED, G_WRITE);
    const vbs = [bindingOf(d, 'work'), bindingOf(d, 'home')];
    const details = await bindingDetailsWith(d, vbs, readsOf(state));
    expect(details.map((x) => x && { status: x.status, overScoped: x.overScoped, signedInAs: x.signedInAs, provider: x.provider, hint: x.hint })).toEqual([
      { status: 'ok', overScoped: true, signedInAs: 'boss@work.example', provider: 'microsoft', hint: null },
      { status: 'ok', overScoped: true, signedInAs: 'me@gmail.example', provider: 'google', hint: null },
    ]);
    // The stored sign-in is never changed for it.
    expect((await state.linkList()).map((l) => [l.account, l.scopes.length])).toEqual([['home', 2], ['work', 6]]);
  });

  it('relink_required from the health the vault notes: a failure newer than the last success; a later success clears it', async () => {
    const d = await panelWorld([panelAccount('work', 'ms', { ops: READ_ONLY_OPS })]);
    const clock = new FakeClock();
    const state = new FakeState({ now: clock.now });
    await state.linkPut('work', 'microsoft', 'me@corp.example', SEALED, MS_READ);
    const vb = bindingOf(d, 'work');
    await state.noteAuthFor('work', 'ok', 'oauth');
    expect(await bindingStatus({ ...d, state }, vb)).toBe('ok');
    clock.advance(1_000);
    await state.noteAuthFor('work', 'failed', 'oauth');
    expect(await bindingStatus({ ...d, state }, vb)).toBe('relink_required');
    clock.advance(1_000);
    await state.noteAuthFor('work', 'ok', 'oauth');
    expect(await bindingStatus({ ...d, state }, vb)).toBe('ok');
    // Health is not read for iCloud, nor before a sign-in exists.
    const before = state.callCount('healthFor');
    const fresh = new FakeState();
    expect(await bindingStatus({ ...d, state: fresh }, vb)).toBe('not_linked');
    expect(fresh.callCount('healthFor')).toBe(0);
    await bindingStatus({ ...d, state }, visibleBindings(d, ALL, 'mail')[0]!);
    expect(state.callCount('healthFor')).toBe(before);
  });

  it('app_credentials_rejected (S2 fix pass B-2): from the vault\'s app_rejected note, after not_linked and before relink_required; a later success clears it', async () => {
    const d = await panelWorld([panelAccount('work', 'ms', { ops: READ_ONLY_OPS }), panelAccount('home', 'google', { ops: READ_ONLY_OPS })]);
    const clock = new FakeClock();
    const state = new FakeState({ now: clock.now });
    const vb = bindingOf(d, 'work');
    // Not signed in: not_linked wins over the note.
    await state.noteAuthFor('work', 'app_rejected', 'oauth');
    expect(await bindingStatus({ ...d, state }, vb)).toBe('not_linked');
    await state.linkPut('work', 'microsoft', 'me@corp.example', SEALED, MS_READ);
    expect(await bindingStatus({ ...d, state }, vb)).toBe('app_credentials_rejected');
    // It wins over relink_required (a row of the other provider), whose fix is the sign-in the app refuses anyway.
    await state.linkPut('home', 'microsoft', 'me@corp.example', SEALED, MS_READ);
    await state.noteAuthFor('home', 'app_rejected', 'oauth');
    expect(await bindingStatus({ ...d, state }, bindingOf(d, 'home'))).toBe('app_credentials_rejected');
    // A later success clears it; a later refused grant is relink_required again.
    clock.advance(1_000);
    await state.noteAuthFor('work', 'ok', 'oauth');
    expect(await bindingStatus({ ...d, state }, vb)).toBe('ok');
    clock.advance(1_000);
    await state.noteAuthFor('work', 'failed', 'oauth');
    expect(await bindingStatus({ ...d, state }, vb)).toBe('relink_required');
    clock.advance(1_000);
    await state.noteAuthFor('work', 'app_rejected', 'oauth');
    expect(await bindingStatus({ ...d, state }, vb)).toBe('app_credentials_rejected');
    // account_info's detail and accounts_list carry the status and its hint (the Provider apps page).
    const [detail] = await bindingDetailsWith(d, [vb], readsOf(state));
    expect(detail).toMatchObject({ status: 'app_credentials_rejected', hint: restStatusHint('app_credentials_rejected') });
    expect(restStatusHint('app_credentials_rejected')).toContain('Provider apps');
    const view = await accountsListView({ ...d, state }, ALL, 'mail', caps);
    expect(view.accounts.find((a) => a.account === 'work')).toMatchObject({
      status: 'app_credentials_rejected', categories: { mail: { status: 'app_credentials_rejected', hint: restStatusHint('app_credentials_rejected') } },
    });
    // The healthy read path reads health exactly as before: once per call.
    const before = state.callCount('healthFor');
    await bindingStatus({ ...d, state }, vb);
    expect(state.callCount('healthFor') - before).toBe(1);
  });

  it('an unknown error code in stored health never throws and is not read as either note', async () => {
    const d = await panelWorld([panelAccount('work', 'ms', { ops: READ_ONLY_OPS })]);
    const vb = bindingOf(d, 'work');
    const reads: StatusReads = {
      circuitOpen: async () => false,
      links: async () => [{ account: 'work', provider: 'microsoft', address: 'me@corp.example', linkId: 'L1', scopes: MS_READ, linkedAt: 1, updatedAt: 1 }],
      health: async (accounts) => accounts.map((account) => ({
        account, circuit: { open: false, consecutiveFailures: 0, openedAt: null }, lastOkAt: null, lastErrorCode: 'some_future_code' as never, lastErrorAt: 5,
      })),
    };
    expect(await bindingStatusesWith(d, [vb], reads)).toEqual(['ok']);
  });

  it('every hint is a plain sentence without an id, scope or secret, and only for a status that is not ok', () => {
    for (const s of ['config_problem', 'not_linked', 'app_credentials_rejected', 'relink_required', 'insufficient_scope'] as const) {
      const h = restStatusHint(s)!;
      expect(h.length).toBeGreaterThan(20);
      expect(h).not.toMatch(/https?:|Mail\.|gmail\.|scope|[0-9a-f]{8}-/i);
    }
    expect(restStatusHint('ok')).toBeNull();
    expect(restStatusHint('circuit_open')).toBeNull();
  });

  it('bindingStatusesWith: statuses from reads the caller supplies (no state object), each read asked only when needed; bindingStatuses is the same', async () => {
    const d = await panelWorld([panelAccount('m365', 'ms', { ops: READ_ONLY_OPS }), panelAccount('gmail', 'google', { ops: READ_ONLY_OPS })]);
    const { env, cfg } = d;
    const vbs = visibleBindings({ env, cfg }, ALL);
    const calls = { circuit: 0, links: 0, health: 0 };
    const linkRow = (account: string, provider: 'microsoft' | 'google'): LinkInfo => ({
      account, provider, address: 'me@corp.example', linkId: `L-${account}`, scopes: provider === 'microsoft' ? MS_READ : G_READ, linkedAt: 1, updatedAt: 1,
    });
    const reads = (open: boolean, linked: string[]): StatusReads => ({
      circuitOpen: async () => { calls.circuit++; return open; },
      links: async () => { calls.links++; return linked.map((a) => linkRow(a, a === 'gmail' ? 'google' : 'microsoft')); },
      health: async (accounts) => { calls.health++; return accounts.map((account): AccountHealth => ({ account, circuit: { open: false, consecutiveFailures: 0, openedAt: null }, lastOkAt: null, lastErrorCode: null, lastErrorAt: null })); },
    });
    const closed = await bindingStatusesWith({ env, cfg }, vbs, reads(false, []));
    const statusOf = (r: (string | null)[], account: string, category: string): string | null => r[vbs.findIndex((v) => v.account === account && v.category === category)] ?? null;
    expect(statusOf(closed, 'icloud', 'mail')).toBe('ok');
    expect(statusOf(closed, 'm365', 'mail')).toBe('not_linked');
    expect(statusOf(closed, 'gmail', 'mail')).toBe('not_linked');
    // Each read is made through the object the caller passed, once per binding that needs it; health is never read without a sign-in.
    expect(calls.circuit).toBe(vbs.filter((v) => v.account === 'icloud').length);
    expect(calls.links).toBe(vbs.filter((v) => v.binding.connector === 'graph-mail' || v.binding.connector === 'gmail-mail').length);
    expect(calls.health).toBe(0);
    expect(statusOf(await bindingStatusesWith({ env, cfg }, vbs, reads(true, ['m365'])), 'icloud', 'mail')).toBe('circuit_open');
    calls.health = 0;
    const both = await bindingStatusesWith({ env, cfg }, vbs, reads(false, ['m365', 'gmail']));
    expect([statusOf(both, 'm365', 'mail'), statusOf(both, 'gmail', 'mail')]).toEqual(['ok', 'ok']);
    // Health is read ONCE per call, for every Google and Microsoft account at once.
    expect(calls.health).toBe(1);
    // A read that fails marks only the bindings that needed it as null (could not be worked out), the rest keep their status.
    const broken = await bindingStatusesWith({ env, cfg }, vbs, { ...reads(false, []), links: async () => { throw new Error('down'); } });
    expect(statusOf(broken, 'm365', 'mail')).toBeNull();
    expect(statusOf(broken, 'icloud', 'mail')).toBe('ok');
    // bindingStatuses (the state-object form) answers exactly the same.
    const state = new FakeState();
    await state.linkPut('m365', 'microsoft', 'me@corp.example', SEALED, MS_READ);
    expect(await bindingStatuses({ env, cfg, state }, vbs)).toEqual(await bindingStatusesWith({ env, cfg }, vbs, reads(false, ['m365'])));
  });

  it('accountsListView: a Google or Microsoft category carries its status and a plain hint; iCloud\'s are unchanged', async () => {
    const d = await panelWorld([panelAccount('work', 'ms', { ops: READ_ONLY_OPS }), panelAccount('home', 'google', { draftOnly: true })]);
    const state = new FakeState();
    await state.linkPut('home', 'google', 'me@gmail.example', SEALED, G_WRITE);
    const v = await accountsListView({ ...d, state }, ALL, 'mail', caps);
    expect(v.accounts.map((a) => [a.account, a.status])).toEqual([['icloud', 'ok'], ['work', 'not_linked'], ['home', 'ok']]);
    expect(v.accounts[1]!.categories.mail).toEqual({
      tags: ['work'], connector: 'graph-mail', access: 'read-only', capabilities: ['cap:graph-mail'], status: 'not_linked', hint: restStatusHint('not_linked'),
    });
    expect(v.accounts[2]!.categories.mail).toEqual({ tags: ['work'], connector: 'gmail-mail', access: 'read-write-draft', capabilities: ['cap:gmail-mail'] });
    expect(v.tags).toEqual(['personal', 'work']);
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

// =====================================================================================================================
// S5a: accounts at other providers

const PREF = (id: string): string => `acct:${id}:0123456789ab`;
const pdef = (id: string, over: Partial<ProviderAccountDef> = {}): ProviderAccountDef => providerDef({ passwordRef: PREF(id), ...PROVIDER_DAV, ...over });

function providerWorld(accounts: Record<string, ProviderAccountDef>, o: { env?: Record<string, unknown>; icloudPassword?: boolean } = {}): { env: Env; cfg: Config } {
  const env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, ...(o.env ?? {}) } as Partial<Env>);
  const items = { accounts, icloudPassword: o.icloudPassword === true ? { ref: PREF('icloud') } : null };
  return { env, cfg: withSettings(parseConfig(env), panelSnapshot(panelDoc({ extra: { providers: { minReader: 1, items } } }))) };
}

describe('S5a: provider bindings, session accounts and deps', () => {
  it('visibleBindings: up to three bindings per account; ops = switch ∧ policy ∧ family ∧ the deployment\'s switch', () => {
    const d = providerWorld({ fastmail: pdef('fastmail'), ro: pdef('ro', { user: 'r@example.org', address: 'r@example.org', readOnly: true }), off: pdef('off', { user: 'o@example.org', address: 'o@example.org', enabled: false }) });
    expect(visibleBindings(d, ALL).map(keyOf).slice(3)).toEqual(['fastmail/mail', 'fastmail/calendar', 'fastmail/contacts', 'ro/mail', 'ro/calendar', 'ro/contacts']);
    const ops = (x: { env: Env; cfg: Config }, id: string, c: 'mail' | 'calendar' | 'contacts') => visibleBindings(x, ALL, c).find((v) => v.account === id)!.ops;
    expect(ops(d, 'fastmail', 'mail')).toEqual({ read: true, write: true, send: true });
    expect(ops(d, 'fastmail', 'calendar')).toEqual({ read: true, write: true, send: false });
    expect(ops(d, 'ro', 'mail')).toEqual({ read: true, write: false, send: false });
    const capped = providerWorld({ fastmail: pdef('fastmail') }, { env: { CAP_MAIL_SEND: 'false', CAP_CALENDAR_WRITE: 'false', CAP_CONTACTS_READ: 'false' } });
    expect(ops(capped, 'fastmail', 'mail')).toEqual({ read: true, write: true, send: false });
    expect(ops(capped, 'fastmail', 'calendar')).toEqual({ read: true, write: false, send: false });
    expect(ops(capped, 'fastmail', 'contacts')).toEqual({ read: false, write: false, send: false });
    const weak = providerWorld({ fastmail: pdef('fastmail') }, { env: { LINKED_TOKEN_KEY: 'short' } });
    expect(ops(weak, 'fastmail', 'mail')).toEqual({ read: false, write: false, send: false });
    // Asked over the account's own Config the answer is the request's.
    expect(visibleBindings({ env: d.env, cfg: accountConfig(d.cfg, 'fastmail')! }, ALL)).toEqual(visibleBindings(d, ALL));
  });

  it('isProviderBinding: the panel\'s provider accounts only; their mail ids are of the IMAP family', () => {
    const d = providerWorld({ fastmail: pdef('fastmail') });
    expect(visibleBindings(d, ALL).filter(isProviderBinding).map(keyOf)).toEqual(['fastmail/mail', 'fastmail/calendar', 'fastmail/contacts']);
    expect(accountKindOf(visibleBindings(d, ALL))('fastmail')).toBe('icloud');
    // A password account of the config file is not one, and stays off.
    const file = visibleBindings(declared(), ALL).filter((v) => v.account === 'fastmail');
    expect(file.length).toBeGreaterThan(0);
    for (const v of file) {
      expect(isProviderBinding(v)).toBe(false);
      expect(v.ops).toEqual({ read: false, write: false, send: false });
    }
  });

  it('sessionAccountOf: servers and names from the login object, two leases, no Worker secret; icloud is icloudSessionAccount\'s', () => {
    const d = providerWorld({ fastmail: pdef('fastmail', { smtpUser: 'alice-smtp', user: 'alice', mail: { ...providerDef().mail!, folders: { junk: 'Bulk' } } }) });
    const a = sessionAccountOf(d, 'fastmail')!;
    expect(a).toEqual({ id: 'fastmail', address: 'alice@example.org', imapUser: 'alice', smtpUser: 'alice-smtp', secret: null, login: accountConfig(d.cfg, 'fastmail')!.account!.login,
      maxLeases: 2, overrides: { junk: 'Bulk' }, wideFolderNames: true, writable: true });
    expect(a.login).toBe(accountConfig(d.cfg, 'fastmail')!.account!.login);
    expect(sessionAccountOf({ env: d.env, cfg: accountConfig(d.cfg, 'fastmail')! }, 'fastmail')).toEqual(a);
    expect(sessionAccountOf(d, 'icloud')).toEqual(icloudSessionAccount(d));
    // Today's descriptor, without a new property, while the owner stored no iCloud password.
    expect(Object.keys(icloudSessionAccount(d)!)).toEqual(['id', 'address', 'imapUser', 'smtpUser', 'secret', 'maxLeases', 'overrides', 'writable']);
    expect(icloudSessionAccount(d)!.secret).toBe('APPLE_APP_PASSWORD');
    for (const id of ['nobody', '', 'work']) expect(sessionAccountOf(d, id), id).toBeNull();
    expect(sessionAccountOf(providerWorld({ fastmail: pdef('fastmail', { mail: null }) }), 'fastmail')).toBeNull();
    expect(sessionAccountOf(providerWorld({ fastmail: pdef('fastmail', { enabled: false }) }), 'fastmail')).toBeNull();
    expect(sessionAccountOf(providerWorld({ fastmail: pdef('fastmail', { readOnly: false, mail: { ...providerDef().mail!, ops: { read: true, write: false, send: false } } }) }), 'fastmail')!.writable).toBe(false);
  });

  it('icloud with its password on the panel: the login object, and no Worker secret beside it', () => {
    const a = icloudSessionAccount(providerWorld({}, { icloudPassword: true }))!;
    expect(a.login).toBe(ICLOUD_PANEL_LOGIN);
    expect(a.secret).toBeNull();
    expect(a.wideFolderNames).toBeUndefined();
  });

  it('accountDeps: icloud is the same object; a provider account changes the Config alone; the mail filter travels, a missing one stays missing', () => {
    const d = providerWorld({ fastmail: pdef('fastmail') });
    const t = createTestDeps();
    const deps = { ...t.deps, env: d.env, cfg: d.cfg, mailFilter: null };
    expect(accountDeps(deps, 'icloud')).toBe(deps);
    const own = accountDeps(deps, 'fastmail');
    expect(own.cfg).toBe(accountConfig(d.cfg, 'fastmail'));
    for (const k of ['env', 'log', 'state', 'egress', 'now', 'mailFilter'] as const) expect(own[k], k).toBe(deps[k]);
    expect(accountDeps(own, 'fastmail')).toBe(own);
    expect(accountDeps(own, 'icloud').cfg).toBe(d.cfg);
    const { mailFilter: _none, ...without } = deps;
    expect('mailFilter' in accountDeps(without as typeof deps, 'fastmail')).toBe(false);
    for (const id of ['nobody', 'constructor']) expect(() => accountDeps(deps, id), id).toThrow(BridgeError);
  });
});

describe('S5a: the status of provider accounts and of iCloud with a panel password', () => {
  const caps = (c: string): readonly string[] => [`cap:${c}`];
  const statusIn = async (d: { env: Env; cfg: Config }, state: FakeState, account: string): Promise<string> =>
    bindingStatus({ ...d, state }, visibleBindings(d, ALL, 'mail').find((v) => v.account === account)!);

  it('config_problem, password_missing, circuit_open, password_rejected, ok: the first that applies, per account', async () => {
    const d = providerWorld({ fastmail: pdef('fastmail'), other: pdef('other', { user: 'o@example.org', address: 'o@example.org' }) });
    const weak = providerWorld({ fastmail: pdef('fastmail') }, { env: { LINKED_TOKEN_KEY: 'short' } });
    const state = new FakeState();
    expect(await statusIn(weak, state, 'fastmail')).toBe('config_problem');
    expect(await statusIn(d, state, 'fastmail')).toBe('password_missing');
    await state.secretPut(PREF('fastmail'), SEALED);
    await state.secretPut(PREF('other'), SEALED);
    expect(await statusIn(d, state, 'fastmail')).toBe('ok');
    await state.noteAuthFor('fastmail', 'failed', 'f'.repeat(16));
    expect(await statusIn(d, state, 'fastmail')).toBe('password_rejected');
    for (let i = 0; i < 2; i++) await state.noteAuthFor('fastmail', 'failed', 'f'.repeat(16));
    expect(await statusIn(d, state, 'fastmail')).toBe('circuit_open');
    expect(await statusIn(d, state, 'other')).toBe('ok');
    expect(await statusIn(d, state, 'icloud')).toBe('ok');
  });

  it('iCloud: password_missing when the panel\'s password is not there or cannot be opened; without one nothing new is read', async () => {
    const set = providerWorld({}, { icloudPassword: true });
    const state = new FakeState();
    expect(await statusIn(set, state, 'icloud')).toBe('password_missing');
    await state.secretPut(PREF('icloud'), SEALED);
    expect(await statusIn(set, state, 'icloud')).toBe('ok');
    expect(await statusIn(providerWorld({}, { icloudPassword: true, env: { LINKED_TOKEN_KEY: 'short' } }), state, 'icloud')).toBe('password_missing');
    const plain = new FakeState();
    const env = testEnv();
    expect(await statusIn({ env, cfg: parseConfig(env) }, plain, 'icloud')).toBe('ok');
    expect(plain.calls.map((c) => c.method)).toEqual(['getControl']);
  });

  it('reads the caller supplies without secretNames judge no missing password; one listing and one health read serve every binding', async () => {
    const d = providerWorld({ fastmail: pdef('fastmail'), other: pdef('other', { user: 'o@example.org', address: 'o@example.org' }) });
    const state = new FakeState();
    const vbs = visibleBindings(d, ALL).filter(isProviderBinding);
    expect(await bindingStatusesWith(d, vbs, readsOf(state))).toEqual(vbs.map(() => 'ok'));
    await state.secretPut(PREF('fastmail'), SEALED);
    state.calls.length = 0;
    expect(await bindingStatuses({ ...d, state }, vbs)).toEqual(['ok', 'ok', 'ok', 'password_missing', 'password_missing', 'password_missing']);
    expect([state.callCount('secretList'), state.callCount('healthFor')]).toEqual([1, 1]);
  });

  it('accountsListView: the connector, the access, the status and a plain hint; no server or user name anywhere', async () => {
    const d = providerWorld({ fastmail: pdef('fastmail', { draftOnly: true, user: 'alice-login', calendar: null, contacts: null }) });
    const v = await accountsListView({ ...d, state: new FakeState() }, ALL, 'mail', caps);
    expect(v.accounts[1]).toEqual({ account: 'fastmail', label: 'Fastmail', status: 'password_missing', categories: { mail: {
      tags: ['personal'], connector: 'imap', access: 'read-write-draft', capabilities: ['cap:imap'], status: 'password_missing', hint: providerStatusHint('password_missing'),
    } } });
    expect(JSON.stringify(v)).not.toMatch(/example\.org|example\.net|alice|acct:/);
    for (const s of ['config_problem', 'password_missing', 'password_rejected', 'circuit_open'] as const) expect(providerStatusHint(s)!, s).toMatch(/owner page/);
    expect(providerStatusHint('ok')).toBeNull();
  });
});
