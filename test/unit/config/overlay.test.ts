// The panel settings overlay (Run 2, S2): withSettings (src/core/config.ts) and the panel half of buildGatewayConfig
// (src/config/load.ts). With no stored settings nothing changes (the very same Config object); otherwise panel apps and
// accounts appear, the iCloud switches only restrict, the policy's lists sit under the deployment's legacy ceilings, and
// every unreadable section fails closed on its own.
import { afterEach, describe, expect, it } from 'vitest';
import { requireBindingPolicy } from '../../../src/config/binding-policy';
import { __setGatewayConfigForTest, buildGatewayConfig, getGatewayConfigFor } from '../../../src/config/load';
import shipped from '../../../src/config/pyramid.config';
import type { GatewayConfig } from '../../../src/config/schema';
import { baseConfigOf, parseConfig, withSettings, type Config } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { BridgeError } from '../../../src/core/errors';
import { capFor, policyForBinding } from '../../../src/core/policy';
import { visibleBindings } from '../../../src/gateway/accounts';
import { EMPTY_VIEW, type SettingsSnapshot } from '../../../src/settings/doc';
import { failClosedFor } from '../../../src/settings/validate';
import { ICLOUD_SERVERS } from '../../../src/core/provider-endpoints';
import type { ProviderAccountDef } from '../../../src/settings/provider-doc';
import { PROVIDER_DAV, providerDef } from '../../fakes/fake-providers';
import { testEnv } from '../../fakes/test-deps';
import { panelAccount, panelApps, panelDoc, panelSnapshot, STRONG_KEY } from './helpers';

afterEach(() => __setGatewayConfigForTest(null));

const envWith = (over: Partial<Env> = {}): Env => testEnv({ LINKED_TOKEN_KEY: STRONG_KEY, ...over });
const model = (env: Env, cfg: Config): GatewayConfig => buildGatewayConfig(shipped, env, cfg);

describe('nothing stored: the very same Config object', () => {
  it('rev 0 with an empty document, PANEL_SETTINGS off, and a document without the four sections', () => {
    const cfg = parseConfig(envWith());
    expect(withSettings(cfg, panelSnapshot(null))).toBe(cfg);
    const off: SettingsSnapshot = { rev: -1, doc: null, problems: [], source: 'off', view: EMPTY_VIEW, at: 0 };
    expect(withSettings(cfg, off)).toBe(cfg);
    expect(withSettings(cfg, panelSnapshot(panelDoc({ extra: { tools: { minReader: 2, items: {} } } })))).toBe(cfg);
    expect(cfg.panel).toBeNull();
  });

  it('PANEL_SETTINGS off ignores even a full document', async () => {
    const cfg = parseConfig(envWith());
    const doc = panelDoc({ apps: await panelApps(), accounts: [panelAccount('work', 'ms')], icloud: { enabled: false, ops: { read: false, write: false, send: false }, readOnly: true, draftOnly: true } });
    const snap = panelSnapshot(doc);
    expect(withSettings(cfg, { ...snap, source: 'off' })).toBe(cfg);
  });
});

describe('memo and base', () => {
  it('one overlay per (deployment Config, view); an overlay of an overlay starts from the deployment Config', async () => {
    const cfg = parseConfig(envWith());
    const snap = panelSnapshot(panelDoc({ apps: await panelApps(), accounts: [panelAccount('work', 'ms')] }));
    const a = withSettings(cfg, snap);
    expect(a).not.toBe(cfg);
    expect(withSettings(cfg, snap)).toBe(a);
    expect(withSettings(a, snap)).toBe(a);
    expect(baseConfigOf(a)).toBe(cfg);
    expect(baseConfigOf(cfg)).toBe(cfg);
    expect(withSettings(a, panelSnapshot(null))).toBe(cfg);
    expect(Object.isFrozen(a)).toBe(true);
    expect(a.panel).toMatchObject({ rev: 1, source: 'store' });
    // The gateway model is memoized per overlay object.
    const env = envWith();
    expect(getGatewayConfigFor(env, a)).toBe(getGatewayConfigFor(env, a));
    expect(getGatewayConfigFor(env, a).panelRev).toBe(1);
  });
});

describe('panel apps and accounts', () => {
  it('a Microsoft and a Google account: panel apps, `work`-tagged accounts with one mail binding, families on', async () => {
    const env = envWith();
    const cfg = withSettings(parseConfig(env), panelSnapshot(panelDoc({ apps: await panelApps(),
      accounts: [panelAccount('work', 'ms', { loginHint: 'me@corp.example' }), panelAccount('home', 'google', { ops: { read: true, write: false, send: false } })] })));
    expect(cfg.flags['m365.mail.read']).toBe(true);
    expect(cfg.effective['m365.mail.read']).toBe(true);
    expect(cfg.effective['gmail.mail.read']).toBe(true);
    const m = model(env, cfg);
    expect(m.issues).toEqual([]);
    expect(m.accounts.map((a) => [a.id, a.source])).toEqual([['icloud', 'env'], ['work', 'panel'], ['home', 'panel']]);
    const work = m.accounts[1]!;
    expect(work).toMatchObject({ label: 'WORK', tags: ['work'], address: 'me@corp.example', auth: { kind: 'oauth2', app: 'ms' } });
    expect(work.services.mail).toMatchObject({ connector: 'graph-mail', ops: { read: true, write: true, send: true }, username: null,
      smtpUsername: null, secret: null, settings: {} });
    expect(m.accounts[2]!.services.mail).toMatchObject({ connector: 'gmail-mail', ops: { read: true, write: false, send: false } });
    expect(m.oauthApps.ms).toMatchObject({ source: 'panel', provider: 'microsoft', authority: 'common', clientId: '11111111-1111-1111-1111-111111111111' });
    expect((m.oauthApps.ms as { secretRef: string }).secretRef).toMatch(/^app:ms:[0-9a-f]{12}$/);
    expect(m.oauthApps.google).toMatchObject({ source: 'panel', provider: 'google', authority: 'google' });
    expect(Object.keys(m.tags)).toContain('work');
  });

  it('a switched-off account keeps its account but has no binding, and lights no family', async () => {
    const env = envWith();
    const cfg = withSettings(parseConfig(env), panelSnapshot(panelDoc({ apps: await panelApps(), accounts: [panelAccount('work', 'ms', { enabled: false })] })));
    expect(cfg.effective['m365.mail.read']).toBe(false);
    expect(model(env, cfg).accounts.find((a) => a.id === 'work')!.services).toEqual({});
  });

  it('without a strong LINKED_TOKEN_KEY the families stay off and linked_token_key_missing is raised; CAP_MAIL_READ is a ceiling', async () => {
    const doc = panelDoc({ apps: await panelApps(), accounts: [panelAccount('work', 'ms')] });
    const weak = withSettings(parseConfig(testEnv({ LINKED_TOKEN_KEY: 'short' })), panelSnapshot(doc));
    expect(weak.effective['m365.mail.read']).toBe(false);
    expect(weak.problems).toContain('linked_token_key_missing');
    const noRead = withSettings(parseConfig(envWith({ CAP_MAIL_READ: 'false' })), panelSnapshot(doc));
    expect(noRead.flags['m365.mail.read']).toBe(true);
    expect(noRead.effective['m365.mail.read']).toBe(false);
  });

  it('per-account switches reach the account policy; readOnly turns writes off in the visible binding', async () => {
    const env = envWith();
    const cfg = withSettings(parseConfig(env), panelSnapshot(panelDoc({ apps: await panelApps(),
      accounts: [panelAccount('work', 'ms', { readOnly: true, draftOnly: true, outboundAllowlist: ['boss@corp.example'], dailyCaps: { send: 3 } })] })));
    const m = model(env, cfg);
    const p = policyForBinding(m, 'work', 'mail')!;
    expect(p.readOnly).toBe(true);
    expect(p.draftOnly).toBe(true);
    expect(capFor(p, 'send')).toBe(3);
    const vb = visibleBindings({ env, cfg }, { tags: '*' }, 'mail').find((x) => x.account === 'work')!;
    expect(vb.ops.write).toBe(false);
    expect(vb.ops.send).toBe(false);
    expect(vb.readOnly).toBe(true);
    // The write path's policy check reads the overlay with no change to its signature.
    expect(() => requireBindingPolicy({ env, cfg }, 'mail', 'work')).toThrow(BridgeError);
  });

  it('a panel account or app colliding with a declared one is dropped with panel_id_conflict', async () => {
    __setGatewayConfigForTest({
      version: 1, tags: { personal: {}, work: {} },
      accounts: [{ id: 'work', label: 'Declared', tags: ['personal'], auth: { kind: 'password', username: 'me@example.com', secret: 'APPLE_APP_PASSWORD' },
        services: { mail: { connector: 'icloud-mail' } } }],
    });
    const env = envWith();
    const cfg = withSettings(parseConfig(env), panelSnapshot(panelDoc({ apps: await panelApps(), accounts: [panelAccount('work', 'ms'), panelAccount('other', 'ms')] })));
    const m = getGatewayConfigFor(env, cfg);
    expect(m.mode).toBe('declared');
    expect(m.accounts.map((a) => [a.id, a.source])).toEqual([['work', 'env'], ['other', 'panel']]);
    expect(m.issues).toEqual(expect.arrayContaining([{ code: 'panel_id_conflict', account: 'work' }]));
  });
});

describe('the iCloud switches only restrict', () => {
  const icloudOps = (env: Env, cfg: Config) => {
    const a = model(env, cfg).accounts.find((x) => x.id === 'icloud')!;
    return { mail: a.services.mail!.ops, calendar: a.services.calendar!.ops, contacts: a.services.contacts!.ops, policy: a.policy };
  };

  it('write off turns write off for every iCloud category; read-only and draft-only are OR-ed', () => {
    const env = envWith();
    const cfg = withSettings(parseConfig(env), panelSnapshot(panelDoc({ icloud: { enabled: true, ops: { read: true, write: false, send: true }, readOnly: false, draftOnly: true } })));
    const o = icloudOps(env, cfg);
    expect(o.mail).toEqual({ read: true, write: false, send: true });
    expect(o.calendar).toEqual({ read: true, write: false, send: false });
    expect(o.contacts).toEqual({ read: true, write: false, send: false });
    expect(o.policy.draftOnly).toBe(true);
    expect(o.policy.readOnly).toBe(false);
  });

  it('switched off: every op off and read-only', () => {
    const env = envWith();
    const cfg = withSettings(parseConfig(env), panelSnapshot(panelDoc({ icloud: { enabled: false, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false } })));
    const o = icloudOps(env, cfg);
    for (const ops of [o.mail, o.calendar, o.contacts]) expect(ops).toEqual({ read: false, write: false, send: false });
    expect(o.policy.readOnly).toBe(true);
  });

  it('can never turn on what the deployment has off', () => {
    const env = envWith({ CAP_MAIL_SEND: 'false', CAP_CALENDAR_WRITE: 'false' });
    const cfg = withSettings(parseConfig(env), panelSnapshot(panelDoc({ icloud: { enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false } })));
    const o = icloudOps(env, cfg);
    expect(o.mail.send).toBe(false);
    expect(o.calendar.write).toBe(false);
  });
});

describe('the policy section under the legacy ceilings (decision D)', () => {
  const policy = (outboundAllowlist: string[], writableSharedCalendars: string[] = [], dailyCaps = {}) =>
    panelDoc({ policy: { outboundAllowlist, dailyCaps, writableSharedCalendars } });

  it('OUTBOUND_ALLOWLIST present: the panel list ∩ the variable', () => {
    const env = envWith();   // the unit env sets OUTBOUND_ALLOWLIST=owner@icloud.com,friend@example.org
    const base = parseConfig(env);
    expect(base.legacyCeilings.outboundAllowlist).toEqual(['owner@icloud.com', 'friend@example.org']);
    const cfg = withSettings(base, panelSnapshot(policy(['friend@example.org', 'stranger@example.net'])));
    expect([...cfg.allowlist]).toEqual(['friend@example.org']);
    expect(model(env, cfg).global.policy.outboundAllowlist).toEqual(['friend@example.org']);
  });

  it('absent: the panel list alone; present and empty: nobody', () => {
    const absent = parseConfig(envWith({ OUTBOUND_ALLOWLIST: undefined }));
    expect([...absent.allowlist]).toEqual([]);
    expect(absent.legacyCeilings.outboundAllowlist).toBeNull();
    expect([...withSettings(absent, panelSnapshot(policy(['stranger@example.net']))).allowlist]).toEqual(['stranger@example.net']);
    const empty = parseConfig(envWith({ OUTBOUND_ALLOWLIST: '' }));
    expect(empty.legacyCeilings.outboundAllowlist).toEqual([]);
    expect([...withSettings(empty, panelSnapshot(policy(['stranger@example.net']))).allowlist]).toEqual([]);
  });

  it('shared calendars: the panel list ∩ CALENDAR_WRITE_SHARED when present (present and empty: none), else the panel list', () => {
    const a = 'k1.L2NhbC9hLw';
    const b = 'k1.L2NhbC9iLw';
    const ceiling = parseConfig(envWith({ CALENDAR_WRITE_SHARED: a }));
    expect([...withSettings(ceiling, panelSnapshot(policy([], [a, b]))).calendarWriteShared]).toEqual([a]);
    // S2 fix pass (A-3): a present variable is a ceiling even when empty, as OUTBOUND_ALLOWLIST already was.
    for (const v of ['', '  ']) {
      const empty = parseConfig(envWith({ CALENDAR_WRITE_SHARED: v }));
      expect(empty.legacyCeilings.writableSharedCalendars, JSON.stringify(v)).toEqual([]);
      expect([...withSettings(empty, panelSnapshot(policy([], [a, b]))).calendarWriteShared], JSON.stringify(v)).toEqual([]);
    }
    const none = parseConfig(envWith({ CALENDAR_WRITE_SHARED: undefined }));
    expect(none.legacyCeilings.writableSharedCalendars).toBeNull();
    const cfg = withSettings(none, panelSnapshot(policy([], [a, b])));
    expect([...cfg.calendarWriteShared]).toEqual([a, b]);
    const icloud = model(envWith(), cfg).accounts.find((x) => x.id === 'icloud')!;
    expect(icloud.services.calendar!.settings).toEqual({ writableShared: ['k2.icloud.L2NhbC9hLw', 'k2.icloud.L2NhbC9iLw'] });
  });

  it('global daily caps: the minimum with the file, in the global scope; the legacy LIMIT_* stay', () => {
    const env = envWith({ LIMIT_SEND_PER_DAY: '9' });
    const cfg = withSettings(parseConfig(env), panelSnapshot(policy([], [], { send: 4, drafts: 2 })));
    const m = model(env, cfg);
    expect(m.global.policy.dailyCaps).toEqual({ send: 4, drafts: 2 });
    const p = policyForBinding(m, 'icloud', 'mail')!;
    expect(p.caps).toEqual(expect.arrayContaining([{ scope: 'global', action: 'send', limit: 4 }, { scope: 'account:icloud', action: 'send', limit: 9 }]));
  });
});

describe('fail closed per section', () => {
  it('an unreadable icloud section (minReader above this code) is read-only and raises settings_section_unreadable', () => {
    const env = envWith();
    const doc = panelDoc({ extra: { icloud: { minReader: 2, items: { enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false } } } });
    const cfg = withSettings(parseConfig(env), panelSnapshot(doc));
    const m = model(env, cfg);
    const icloud = m.accounts.find((x) => x.id === 'icloud')!;
    expect(icloud.services.mail!.ops).toEqual({ read: true, write: false, send: false });
    expect(icloud.policy.readOnly).toBe(true);
    expect(m.issues).toEqual([{ code: 'settings_section_unreadable', variable: 'icloud' }]);
  });

  it('an invalid policy section mails nobody and caps every action at 0', () => {
    const env = envWith();
    const doc = panelDoc({ extra: { policy: { minReader: 1, items: { outboundAllowlist: 'not a list' } } } });
    const cfg = withSettings(parseConfig(env), panelSnapshot(doc));
    expect([...cfg.allowlist]).toEqual([]);
    expect(model(env, cfg).global.policy.dailyCaps).toEqual({ send: 0, drafts: 0, 'mail-updates': 0, 'mail-trash': 0, 'calendar-writes': 0, 'contact-writes': 0, deletes: 0 });
  });

  it('an unavailable store with nothing known fails closed in all four sections', () => {
    const env = envWith();
    const snap: SettingsSnapshot = { rev: -1, doc: null, problems: [{ code: 'settings_unavailable' }], source: 'unavailable',
      view: failClosedFor(['apps', 'accounts', 'icloud', 'policy']), at: 0 };
    const cfg = withSettings(parseConfig(env), snap);
    expect(cfg.panel!.source).toBe('unavailable');
    expect([...cfg.allowlist]).toEqual([]);
    const m = model(env, cfg);
    expect(m.accounts.map((a) => a.id)).toEqual(['icloud']);
    expect(m.accounts[0]!.services.mail!.ops.write).toBe(false);
    expect(m.issues).toEqual([{ code: 'settings_unavailable' }]);
  });
});

// =====================================================================================================================
// S5a: accounts at other providers in the gateway model (overlayPanel)

describe('S5a: provider accounts', () => {
  const REF = (id: string): string => `acct:${id}:0123456789ab`;
  const def = (id: string, over: Partial<ProviderAccountDef> = {}): ProviderAccountDef => providerDef({ passwordRef: REF(id), ...over });
  const section = (accounts: Record<string, ProviderAccountDef>, icloudPassword: { ref: string } | null = null) =>
    ({ providers: { minReader: 1, items: { accounts, icloudPassword } } });
  const modelOf = (accounts: Record<string, ProviderAccountDef>, env = envWith()): GatewayConfig =>
    model(env, withSettings(parseConfig(env), panelSnapshot(panelDoc({ extra: section(accounts) }))));

  it('a standard account: the generic connectors on its own servers, the password\'s NAME as the secret, its own tag and addresses', () => {
    const m = modelOf({ fastmail: def('fastmail', {
      ...PROVIDER_DAV, tag: 'work', aliases: ['al@example.org'], smtpUser: 'alice-smtp', outboundAllowlist: ['boss@example.org'], dailyCaps: { send: 3 }, draftOnly: true,
      calendar: { root: 'https://dav.example.net/cal/', hosts: ['dav2.example.net'], ops: { read: true, write: false }, shared: ['k1.L2FsaWNlL3RlYW0v'] },
      mail: { ...providerDef().mail!, folders: { sent: 'Gesendet' } },
    }) });
    expect(m.issues).toEqual([]);
    const a = m.accounts[1]!;
    expect(a).toMatchObject({ id: 'fastmail', source: 'panel', label: 'Fastmail', tags: ['work'], address: 'alice@example.org', selfAliases: ['al@example.org'],
      auth: { kind: 'password', username: 'alice@example.org', secret: REF('fastmail') } });
    expect(a.services.mail).toEqual({ category: 'mail', connector: 'imap', tags: ['work'], ops: { read: true, write: true, send: true }, username: 'alice@example.org',
      smtpUsername: 'alice-smtp', secret: REF('fastmail'),
      settings: { imapHost: 'mail.example.org', smtpHost: 'smtp.example.org', smtpPort: 465, mailboxOverrides: { sent: 'Gesendet' } } });
    expect(a.services.calendar).toEqual({ category: 'calendar', connector: 'caldav', tags: ['work'], ops: { read: true, write: false, send: false },
      username: 'alice@example.org', smtpUsername: null, secret: REF('fastmail'),
      settings: { root: 'https://dav.example.net/cal/', extraHosts: ['dav2.example.net'], writableShared: ['k2.fastmail.L2FsaWNlL3RlYW0v'] } });
    expect(a.services.contacts).toMatchObject({ connector: 'carddav', settings: { root: 'https://dav.example.net/', extraHosts: [] } });
    const p = policyForBinding(m, 'fastmail', 'mail')!;
    expect([p.draftOnly, capFor(p, 'send')]).toEqual([true, 3]);
    expect(Object.keys(m.tags)).toEqual(expect.arrayContaining(['personal', 'work']));
  });

  it('a further Apple Account: the iCloud connectors, no host in any setting', () => {
    const m = modelOf({ second: def('second', { kind: 'icloud', address: 'b@icloud.com', user: 'b@icloud.com', mail: { ...providerDef().mail!, ...ICLOUD_SERVERS.mail },
      calendar: { ...PROVIDER_DAV.calendar!, root: ICLOUD_SERVERS.calendar.root }, contacts: { ...PROVIDER_DAV.contacts!, root: ICLOUD_SERVERS.contacts.root } }) });
    const s = m.accounts.find((x) => x.id === 'second')!.services;
    expect([s.mail!.connector, s.calendar!.connector, s.contacts!.connector]).toEqual(['icloud-mail', 'icloud-calendar', 'icloud-contacts']);
    expect([s.mail!.settings, s.calendar!.settings, s.contacts!.settings]).toEqual([{ mailboxOverrides: {} }, { writableShared: [] }, {}]);
  });

  it('switched off: the account without a binding; a chosen address book reaches the binding', () => {
    expect(modelOf({ fastmail: def('fastmail', { enabled: false }) }).accounts[1]!.services).toEqual({});
    const m = modelOf({ fastmail: def('fastmail', { mail: null, contacts: { ...PROVIDER_DAV.contacts!, book: '/alice/friends/' } }) });
    expect(m.accounts[1]!.services.contacts!.settings).toMatchObject({ book: '/alice/friends/' });
    expect(m.accounts[1]!.services.mail).toBeUndefined();
  });

  it('a server that is this deployment\'s own host name leaves that service out (only the deployment knows its name)', () => {
    const m = modelOf({ fastmail: def('fastmail', { mail: { ...providerDef().mail!, smtpHost: 'mail.bridge.test' }, calendar: { ...PROVIDER_DAV.calendar!, hosts: ['bridge.test'] },
      contacts: PROVIDER_DAV.contacts }) });
    expect(Object.keys(m.accounts[1]!.services)).toEqual(['contacts']);
    expect(m.issues).toEqual([{ code: 'host_forbidden', account: 'fastmail', category: 'mail' }, { code: 'host_forbidden', account: 'fastmail', category: 'calendar' }]);
  });

  it('an id a deployment account has stays the deployment\'s', () => {
    __setGatewayConfigForTest({
      version: 1, tags: { personal: {} },
      accounts: [{ id: 'fastmail', label: 'Declared', tags: ['personal'], auth: { kind: 'password', username: 'me@example.com', secret: 'APPLE_APP_PASSWORD' },
        services: { mail: { connector: 'icloud-mail' } } }],
    });
    const env = envWith();
    const m = getGatewayConfigFor(env, withSettings(parseConfig(env), panelSnapshot(panelDoc({ extra: section({ fastmail: def('fastmail'), other: def('other', { user: 'o@example.org', address: 'o@example.org' }) }) }))));
    expect(m.accounts.map((a) => [a.id, a.source])).toEqual([['fastmail', 'env'], ['other', 'panel']]);
    expect(m.issues).toEqual(expect.arrayContaining([{ code: 'panel_id_conflict', account: 'fastmail' }]));
  });

  it('the panel\'s iCloud password: the synthesized account has its bindings without the Worker secret, a declared one is not secret_missing', () => {
    const env = envWith({ APPLE_APP_PASSWORD: undefined });
    const cfg = withSettings(parseConfig(env), panelSnapshot(panelDoc({ extra: section({}, { ref: REF('icloud') }) })));
    expect(Object.keys(model(env, cfg).accounts[0]!.services)).toEqual(['mail', 'calendar', 'contacts']);
    const literal = { version: 1, tags: { personal: {} }, accounts: ['icloud', 'other'].map((id) => ({ id, label: id, tags: ['personal'],
      auth: { kind: 'password', username: 'me@example.com', secret: 'APPLE_APP_PASSWORD' }, services: { mail: { connector: 'icloud-mail' } } })) };
    const m = buildGatewayConfig(literal, env, cfg);
    expect(m.accounts.map((a) => [a.id, Object.keys(a.services)])).toEqual([['icloud', ['mail']], ['other', []]]);
    expect(m.issues.filter((i) => i.code === 'secret_missing')).toEqual([{ code: 'secret_missing', account: 'other', category: 'mail' }]);
    expect(buildGatewayConfig(literal, env, parseConfig(env)).accounts[0]!.services).toEqual({});
  });
});
