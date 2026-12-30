// Typed config validation (GATEWAY-DESIGN §7.3, §7.4, §12.3; SEC-94): every problem fails closed per item, never
// throws, and never echoes a configured value; the secret-name rule; the per-isolate memo.
import { afterEach, describe, expect, it } from 'vitest';
import {
  __setGatewayConfigForTest, buildGatewayConfig, checkOwnerHost, checkOwnerUrl, checkSecretName, getGatewayConfig, getGatewayConfigFor, parsePolicy,
  RESERVED_BINDING_NAMES, RESERVED_SECRET_NAMES,
} from '../../../src/config/load';
import { AccountIdZ, CONFIG_ISSUE_CODES, type ConfigIssue, type GatewayConfig } from '../../../src/config/schema';
import { CONFIG_VARS, getConfig, parseConfig } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { clone, stubBindings, WORKED_EXAMPLE, WORKED_EXAMPLE_SECRETS } from './helpers';

/** An environment with no legacy variables (so no legacy issues), the public hostname and the example's secrets. */
function cleanEnv(over: Record<string, unknown> = {}): Env {
  return { ...stubBindings(), PUBLIC_HOSTNAME: 'bridge.test', ...WORKED_EXAMPLE_SECRETS, ...over } as unknown as Env;
}
const build = (literal: unknown, env: Env = cleanEnv()): GatewayConfig => buildGatewayConfig(literal, env, parseConfig(env));

const TAGS = { personal: {}, work: {}, family: {} };
const PW = { kind: 'password', username: 'me@example.com', secret: 'APPLE_APP_PASSWORD' } as const;
/** A one-account declared config; `acct` is merged over a valid iCloud account with a mail binding. */
function one(acct: Record<string, unknown> = {}, top: Record<string, unknown> = {}): Record<string, unknown> {
  return { version: 1, tags: TAGS, accounts: [{ id: 'icloud', label: 'iCloud', tags: ['personal'], auth: PW,
    services: { mail: { connector: 'icloud-mail' } }, ...acct }], ...top };
}
/** The same with one binding under `category`. */
const withBinding = (category: string, binding: unknown, acct: Record<string, unknown> = {}, top: Record<string, unknown> = {}) =>
  one({ services: { [category]: binding }, ...acct }, top);
const codes = (m: GatewayConfig): string[] => m.issues.map((i) => i.code);

describe('the worked example (GATEWAY-DESIGN §7.2)', () => {
  it('parses with zero issues when its secrets are set, every account and binding present', () => {
    const m = build(WORKED_EXAMPLE);
    expect(m.issues).toEqual([]);
    expect(m.mode).toBe('declared');
    expect(m.accounts.map((a) => [a.id, Object.keys(a.services)])).toEqual([
      ['icloud', ['mail', 'calendar', 'contacts']], ['m365', ['mail', 'calendar']], ['gmail', ['mail', 'calendar']],
      ['school', ['mail']], ['fastmail', ['mail', 'calendar', 'contacts']],
    ]);
    const icloud = m.accounts[0]!;
    expect(icloud.services.calendar!.tags).toEqual(['personal', 'family']);
    expect(icloud.services.mail!.tags).toEqual(['personal']);
    const fm = m.accounts[4]!;
    expect(fm.services.calendar).toMatchObject({ username: 'me@fastmail.example', secret: 'FASTMAIL_DAV_PASSWORD' });
    expect(fm.services.mail).toMatchObject({ secret: 'FASTMAIL_MAIL_PASSWORD', settings: { imapHost: 'imap.fastmail.com', smtpPort: 465 } });
    expect(m.accounts[1]!.services.mail).toMatchObject({ secret: 'M365_CLIENT_SECRET', ops: { read: true, write: true, send: true } });
    expect(m.tags.work!.policy).toMatchObject({ outboundAllowlist: ['boss@corp.example', 'team@corp.example'], dailyCaps: { send: 20 } });
    expect(m.tags.school!.policy!.readOnly).toBe(true);
    expect(m.global.policy.outboundAllowlist).toHaveLength(4);
  });

  it('without its secrets, each binding that needs one is absent with secret_missing', () => {
    const m = build(WORKED_EXAMPLE, cleanEnv({ FASTMAIL_DAV_PASSWORD: undefined, GMAIL_CLIENT_SECRET: '' }));
    expect(m.accounts.find((a) => a.id === 'fastmail')!.services).not.toHaveProperty('calendar');
    expect(m.accounts.find((a) => a.id === 'gmail')!.services).toEqual({});
    expect(m.issues).toEqual(expect.arrayContaining([
      { code: 'secret_missing', account: 'fastmail', category: 'calendar' }, { code: 'secret_missing', account: 'fastmail', category: 'contacts' },
      { code: 'secret_missing', account: 'gmail', category: 'mail' }, { code: 'secret_missing', account: 'school', category: 'mail' },
    ]));
  });
});

describe('one case per issue code', () => {
  it('config_invalid: the top level fails the schema → no accounts and no synthesis', () => {
    const bad: unknown[] = [null, 'x', { version: 2, tags: {}, accounts: [] }, { version: 1, accounts: [] }, { version: 1, tags: {}, accounts: {} },
      { version: 1, tags: {}, accounts: [], extra: 1 }, { version: 1, tags: { 'Bad Tag': {} }, accounts: [] },
      { version: 1, tags: {}, accounts: [], global: { fanout: { other: 1 } } }, { version: 1, tags: {}, accounts: new Array(33).fill({}) }];
    for (const literal of bad) {
      const m = build(literal);
      expect(m.issues, JSON.stringify(literal)).toEqual([{ code: 'config_invalid' }]);
      expect(m.accounts).toEqual([]);
      expect(m.mode).toBe('invalid');
    }
  });

  it('config_invalid: a literal whose getters throw yields the invalid model, never a throw', () => {
    const hostile = new Proxy({}, { get: () => { throw new Error('boom'); }, ownKeys: () => { throw new Error('boom'); } });
    expect(build(hostile).issues).toEqual([{ code: 'config_invalid' }]);
  });

  it('config_invalid on one account (bad label, unknown key, bad address): that account only is absent', () => {
    for (const over of [{ label: '' }, { label: 'x'.repeat(61) }, { nickname: 'x' }, { address: 'not an address' }, { selfAliases: ['bad'] },
      { timeZone: 'Mars/Base' }, { auth: { kind: 'password' } }, { services: 'x' }]) {
      const m = build({ ...one(over), accounts: [...(one(over).accounts as unknown[]), { id: 'other', label: 'O', tags: ['work'], auth: PW, services: {} }] });
      expect(m.accounts.map((a) => a.id), JSON.stringify(over)).toEqual(['other']);
      expect(m.issues).toEqual([{ code: 'config_invalid', account: 'icloud' }]);
    }
  });

  it('account_id_invalid: account absent; the issue carries no account field', () => {
    for (const id of ['Bad', 'a', '1abc', 'a.b', 'x'.repeat(32), undefined, 7]) {
      const m = build(one({ id }));
      expect(m.accounts).toEqual([]);
      expect(m.issues).toEqual([{ code: 'account_id_invalid' }]);
    }
    expect(build({ version: 1, tags: TAGS, accounts: ['x', null] }).issues).toEqual([{ code: 'account_id_invalid' }]);
  });

  it('account_id_duplicate: BOTH entries absent, others kept', () => {
    const a = (one().accounts as Record<string, unknown>[])[0]!;
    const m = build({ version: 1, tags: TAGS, accounts: [a, { ...a, label: 'second' }, { ...a, id: 'keep' }] });
    expect(m.accounts.map((x) => x.id)).toEqual(['keep']);
    expect(m.issues).toEqual([{ code: 'account_id_duplicate', account: 'icloud' }]);
  });

  it('tag_undeclared on an account (account absent) and on a binding (binding absent); the tag is never echoed', () => {
    const acct = build(one({ tags: ['personal', 'nope'] }));
    expect(acct.accounts).toEqual([]);
    expect(acct.issues).toEqual([{ code: 'tag_undeclared', account: 'icloud' }]);
    const bind = build(withBinding('calendar', { connector: 'icloud-calendar', tags: ['nope'] }));
    expect(bind.accounts[0]!.services).toEqual({});
    expect(bind.issues).toEqual([{ code: 'tag_undeclared', account: 'icloud', category: 'calendar' }]);
  });

  it('tags_invalid: 0 tags, 9 tags, bad syntax, not an array', () => {
    const nine = Array.from({ length: 9 }, (_, i) => `t${i}`);
    const tags = Object.fromEntries(nine.map((t) => [t, {}]));
    for (const t of [[], nine, ['Personal'], 'personal']) {
      const m = build(one({ tags: t }, { tags: { ...TAGS, ...tags } }));
      expect(m.accounts, JSON.stringify(t)).toEqual([]);
      expect(m.issues).toEqual([{ code: 'tags_invalid', account: 'icloud' }]);
      const b = build(withBinding('mail', { connector: 'icloud-mail', tags: t }, {}, { tags: { ...TAGS, ...tags } }));
      expect(b.accounts[0]!.services).toEqual({});
      expect(b.issues).toEqual([{ code: 'tags_invalid', account: 'icloud', category: 'mail' }]);
    }
    expect(build(one({ tags: nine.slice(0, 8) }, { tags: { ...TAGS, ...tags } })).accounts).toHaveLength(1);
  });

  it('connector_unknown and connector_category_mismatch: binding absent', () => {
    for (const b of [{ connector: 'nope' }, { connector: 'Bad Id' }, {}, 'icloud-mail', { connector: 'constructor' }, { connector: '__proto__' }]) {
      const m = build(withBinding('mail', b));
      expect(m.accounts[0]!.services, JSON.stringify(b)).toEqual({});
      expect(m.issues).toEqual([{ code: 'connector_unknown', account: 'icloud', category: 'mail' }]);
    }
    const mm = build(withBinding('calendar', { connector: 'icloud-mail' }));
    expect(mm.accounts[0]!.services).toEqual({});
    expect(mm.issues).toEqual([{ code: 'connector_category_mismatch', account: 'icloud', category: 'calendar' }]);
    const cat = build(withBinding('tasks', { connector: 'icloud-mail' }));
    expect(cat.issues).toEqual([{ code: 'connector_category_mismatch', account: 'icloud' }]);
  });

  it('connector_settings_invalid: binding absent', () => {
    for (const settings of [{ maxConnections: 4 }, { maxConnections: 0 }, { mailboxOverrides: { spam: 'x' } }, { mailboxOverrides: { sent: '' } },
      { mailboxOverrides: { sent: 'a\u0001b' } }, { extra: 1 }, 'x']) {
      const m = build(withBinding('mail', { connector: 'icloud-mail', settings }));
      expect(m.accounts[0]!.services, JSON.stringify(settings)).toEqual({});
      expect(m.issues).toEqual([{ code: 'connector_settings_invalid', account: 'icloud', category: 'mail' }]);
    }
    const imap = build(withBinding('mail', { connector: 'imap', settings: { imapHost: 'imap.example.net', smtpHost: 'smtp.example.net', smtpPort: 25 } }));
    expect(imap.issues).toEqual([{ code: 'connector_settings_invalid', account: 'icloud', category: 'mail' }]);
    expect(build(withBinding('contacts', { connector: 'icloud-contacts', settings: { root: 'https://x.example/' } })).issues)
      .toEqual([{ code: 'connector_settings_invalid', account: 'icloud', category: 'contacts' }]);
  });

  it('host_invalid and host_forbidden (owner-configured hosts, §12.3): binding absent', () => {
    const imap = (imapHost: string) => withBinding('mail', { connector: 'imap', settings: { imapHost, smtpHost: 'smtp.example.net' } });
    for (const h of ['10.0.0.1', '[::1]', 'imap.example.net:993', 'user@imap.example.net', 'IMAP.example.net', 'imap', 'imap.example.net.', '-x.example.net', '']) {
      expect(build(imap(h)).issues, h).toEqual([{ code: 'host_invalid', account: 'icloud', category: 'mail' }]);
    }
    for (const h of ['bridge.test', 'x.bridge.test', 'localhost', 'a.localhost', 'printer.local', 'db.internal', '1.0.0.10.in-addr.arpa', 'foo.workers.dev', 'workers.dev']) {
      expect(build(imap(h)).issues, h).toEqual([{ code: 'host_forbidden', account: 'icloud', category: 'mail' }]);
    }
    const dav = (root: string, extraHosts?: string[]) => withBinding('calendar', { connector: 'caldav', settings: { root, ...(extraHosts ? { extraHosts } : {}) } });
    for (const r of ['http://caldav.example.net/', 'https://u:p@caldav.example.net/', 'https://caldav.example.net:8443/', 'https://caldav.example.net/?q=1',
      'https://caldav.example.net/#f', 'https://192.168.1.1/', 'caldav.example.net', 'https://caldav.example.net/a b']) {
      expect(build(dav(r)).issues, r).toEqual([{ code: 'host_invalid', account: 'icloud', category: 'calendar' }]);
    }
    expect(build(dav('https://bridge.test/dav/')).issues).toEqual([{ code: 'host_forbidden', account: 'icloud', category: 'calendar' }]);
    expect(build(dav('https://caldav.example.net/', ['p01.example.net', 'svc.internal'])).issues).toEqual([{ code: 'host_forbidden', account: 'icloud', category: 'calendar' }]);
    expect(build(dav('https://caldav.example.net/dav/', ['p01.example.net'])).issues).toEqual([]);
    expect(build(imap('imap.example.net')).issues).toEqual([]);
  });

  it('the owner-host helpers directly', () => {
    expect(checkOwnerHost('imap.example.net', '')).toBeNull();
    expect(checkOwnerHost('pyramid.example.org', 'pyramid.example.org')).toBe('host_forbidden');
    expect(checkOwnerHost('a.pyramid.example.org', 'pyramid.example.org')).toBe('host_forbidden');
    expect(checkOwnerHost('notpyramid.example.org', 'pyramid.example.org')).toBeNull();
    expect(checkOwnerHost(42, 'x.example')).toBe('host_invalid');
    expect(checkOwnerUrl('https://caldav.example.net', '')).toBeNull();
    expect(checkOwnerUrl(undefined, '')).toBe('host_invalid');
  });

  it('secret_name_invalid, secret_reserved, secret_missing: binding absent', () => {
    for (const [secret, code] of [['lower_case', 'secret_name_invalid'], ['AB', 'secret_name_invalid'], ['1ABC', 'secret_name_invalid'],
      ['SETUP_TOKEN', 'secret_reserved'], ['MAIL_ADDRESS', 'secret_reserved'], ['OAUTH_KV', 'secret_reserved'], ['NOT_SET_ANYWHERE', 'secret_missing']] as const) {
      const m = build(one({ auth: { ...PW, secret } }));
      expect(m.accounts[0]!.services, secret).toEqual({});
      expect(m.issues).toEqual([{ code, account: 'icloud', category: 'mail' }]);
    }
    // Per-binding secret overrides the account's.
    const per = build(withBinding('mail', { connector: 'icloud-mail', auth: { secret: 'FASTMAIL_MAIL_PASSWORD', username: 'login' } }));
    expect(per.accounts[0]!.services.mail).toMatchObject({ secret: 'FASTMAIL_MAIL_PASSWORD', username: 'login' });
    // An OAuth app's client secret follows the same rule.
    const app = build({ version: 1, tags: TAGS, oauthApps: { corp: { ...WORKED_EXAMPLE.oauthApps.corp, clientSecret: 'LINKED_TOKEN_KEY' } },
      accounts: [{ id: 'm365', label: 'W', tags: ['work'], auth: { kind: 'oauth2', app: 'corp' }, services: { mail: { connector: 'graph-mail' } } }] });
    expect(app.issues).toEqual([{ code: 'secret_reserved', account: 'm365', category: 'mail' }]);
  });

  it('oauth_app_invalid and oauth_app_unknown: account absent', () => {
    const acct = { id: 'wk', label: 'W', tags: ['work'], auth: { kind: 'oauth2', app: 'corp' }, services: { mail: { connector: 'graph-mail' } } };
    const corp = WORKED_EXAMPLE.oauthApps.corp;
    for (const bad of [{ ...corp, tenant: 'common' }, { ...corp, tenant: 'Organizations' }, { ...corp, tenant: 'not a tenant' }, { ...corp, clientId: 'nope' },
      { ...corp, extra: 1 }, { provider: 'github', clientId: 'x', clientSecret: 'X_SECRET' },
      { provider: 'google', clientId: 'nope.apps.googleusercontent.com', clientSecret: 'GMAIL_CLIENT_SECRET' }]) {
      const m = build({ version: 1, tags: TAGS, oauthApps: { corp: bad }, accounts: [acct] });
      expect(m.accounts, JSON.stringify(bad)).toEqual([]);
      expect(m.issues).toEqual([{ code: 'oauth_app_invalid' }, { code: 'oauth_app_invalid', account: 'wk' }]);
    }
    const unknown = build({ version: 1, tags: TAGS, oauthApps: {}, accounts: [acct] });
    expect(unknown.accounts).toEqual([]);
    expect(unknown.issues).toEqual([{ code: 'oauth_app_unknown', account: 'wk' }]);
    // Tenant and client id normalize as today (trimmed, lowercased).
    const ok = build({ version: 1, tags: TAGS, oauthApps: { corp: { ...corp, tenant: ' Corp.Example ', clientId: 'AAAAAAAA-1111-1111-1111-111111111111' } }, accounts: [acct] });
    expect(ok.oauthApps.corp).toMatchObject({ tenant: 'corp.example', clientId: 'aaaaaaaa-1111-1111-1111-111111111111' });
  });

  it('auth_kind_mismatch: binding absent', () => {
    const g = WORKED_EXAMPLE.oauthApps.google;
    const cases: [Record<string, unknown>, string][] = [
      [withBinding('mail', { connector: 'graph-mail' }), 'mail'],                                     // password account, oauth connector
      [{ version: 1, tags: TAGS, oauthApps: { goog: g }, accounts: [{ id: 'wk', label: 'W', tags: ['work'], auth: { kind: 'oauth2', app: 'goog' },
        services: { mail: { connector: 'graph-mail' } } }] }, 'mail'],                                // provider differs
      [{ version: 1, tags: TAGS, oauthApps: { goog: g }, accounts: [{ id: 'wk', label: 'W', tags: ['work'], auth: { kind: 'oauth2', app: 'goog' },
        services: { mail: { connector: 'gmail-mail', auth: { secret: 'GMAIL_CLIENT_SECRET' } } } }] }, 'mail'],   // per-binding auth on OAuth
      [{ version: 1, tags: TAGS, oauthApps: { goog: g }, accounts: [{ id: 'wk', label: 'W', tags: ['work'], auth: { kind: 'oauth2', app: 'goog' },
        services: { calendar: { connector: 'icloud-calendar' } } }] }, 'calendar'],                   // oauth account, password connector
      [one({ auth: { kind: 'custom', secrets: { key: 'X_SECRET' } } }), 'mail'],                      // custom kind: no connector uses it
    ];
    for (const [literal, category] of cases) {
      const m = build(literal);
      expect(Object.keys(m.accounts[0]!.services), JSON.stringify(literal)).toEqual([]);
      expect(m.issues).toEqual([{ code: 'auth_kind_mismatch', account: m.accounts[0]!.id, category }]);
    }
  });

  it('policy_invalid fails closed key by key (account, tag and global levels)', () => {
    const p = (policy: unknown) => build(one({ policy })).accounts[0]!.policy;
    expect(p({ dailyCaps: { send: 501, deletes: 3, drafts: -1, 'mail-trash': 1.5 } }).dailyCaps).toEqual({ send: 0, deletes: 3, drafts: 0, 'mail-trash': 0 });
    expect(p({ dailyCaps: { send: 501 } }).readOnly).toBe(false);
    expect(p({ outboundAllowlist: ['ok@example.com', 'bad'] })).toMatchObject({ outboundAllowlist: [], outboundAllowlistInvalid: true, readOnly: false });
    expect(p({ outboundAllowlist: 'x@example.com' })).toMatchObject({ outboundAllowlist: [], outboundAllowlistInvalid: true });
    expect(p({ outboundAllowlist: [' Ok@Example.com ', 'ok@example.com'] })).toMatchObject({ outboundAllowlist: ['ok@example.com'], outboundAllowlistInvalid: false });
    expect(p({ readOnly: 'yes' }).readOnly).toBe(true);
    expect(p({ draftOnly: 1, readOnly: false }).readOnly).toBe(true);
    expect(p({ readOnly: false, unknownKey: true }).readOnly).toBe(true);
    expect(p({ dailyCaps: { teleport: 1 } }).readOnly).toBe(true);
    expect(p({ dailyCaps: [] }).readOnly).toBe(true);
    expect(p('x').readOnly).toBe(true);
    expect(p({ readOnly: true, draftOnly: true }).readOnly).toBe(true);
    const m = build(one({ policy: { readOnly: 'x' } }));
    expect(m.issues).toEqual([{ code: 'policy_invalid', account: 'icloud' }]);
    expect(m.accounts).toHaveLength(1);                                   // the account stays, read-only
    const tag = build(one({}, { tags: { ...TAGS, work: { policy: { dailyCaps: { send: 9999 } } } } }));
    expect(tag.issues).toEqual([{ code: 'policy_invalid', tag: 'work' }]);
    expect(tag.tags.work!.policy!.dailyCaps).toEqual({ send: 0 });
    const glob = build(one({}, { global: { policy: { bogus: 1 } } }));
    expect(glob.issues).toEqual([{ code: 'policy_invalid' }]);
    expect(glob.global.policy.readOnly).toBe(true);
    let called = 0;
    expect(parsePolicy(undefined, () => called++)).toMatchObject({ readOnly: false, outboundAllowlist: null });
    expect(called).toBe(0);
  });

  it('ops_unsupported: that op off, the binding kept', () => {
    const m = build(withBinding('contacts', { connector: 'icloud-contacts', ops: { read: true, write: true, send: true } }));
    expect(m.accounts[0]!.services.contacts!.ops).toEqual({ read: true, write: true, send: false });
    expect(m.issues).toEqual([{ code: 'ops_unsupported', account: 'icloud', category: 'contacts' }]);
    expect(build(withBinding('mail', { connector: 'icloud-mail' })).accounts[0]!.services.mail!.ops).toEqual({ read: true, write: false, send: false });
  });

  it('fanout_cap_invalid: outside 1..12 → 8', () => {
    for (const n of [0, 13, -1]) {
      const m = build(one({}, { global: { fanout: { maxAccounts: n } } }));
      expect(m.global.fanoutMaxAccounts).toBe(8);
      expect(m.issues).toEqual([{ code: 'fanout_cap_invalid' }]);
    }
    expect(build(one({}, { global: { fanout: { maxAccounts: 6 } } })).global.fanoutMaxAccounts).toBe(6);
    expect(build(one()).global.fanoutMaxAccounts).toBe(8);
  });

  it('legacy_env_restricting: informational, carries the variable name', () => {
    const m = build(one(), cleanEnv({ CAP_MAIL_SEND: 'false', OUTBOUND_ALLOWLIST: '' }));
    expect(m.issues).toEqual([{ code: 'legacy_env_restricting', variable: 'OUTBOUND_ALLOWLIST' }, { code: 'legacy_env_restricting', variable: 'CAP_MAIL_SEND' }]);
  });

  it('covers every issue code', () => {
    expect([...CONFIG_ISSUE_CODES].sort()).toEqual(['account_id_duplicate', 'account_id_invalid', 'auth_kind_mismatch', 'config_invalid',
      'connector_category_mismatch', 'connector_settings_invalid', 'connector_unknown', 'fanout_cap_invalid', 'host_forbidden', 'host_invalid',
      'legacy_env_restricting', 'oauth_app_invalid', 'oauth_app_unknown', 'ops_unsupported', 'panel_id_conflict', 'policy_invalid',
      'secret_missing', 'secret_name_invalid', 'secret_reserved', 'settings_section_unreadable', 'settings_unavailable', 'tag_undeclared',
      'tags_invalid']);
    // The three Run 2 codes are raised only by the panel overlay (test/unit/config/overlay.test.ts); a file never raises them.
  });

  it('every account of the file or the environment has source "env", and with no stored settings panelRev is null', () => {
    const m = build(WORKED_EXAMPLE);
    expect(m.accounts.every((a) => a.source === 'env')).toBe(true);
    expect(m.panelRev).toBeNull();
    const s = build({ version: 1, tags: {}, accounts: [] }, cleanEnv({ MAIL_ADDRESS: 'owner@icloud.com' }));
    expect(s.accounts.map((a) => [a.id, a.source])).toEqual([['icloud', 'env']]);
    expect(s.panelRev).toBeNull();
  });
});

describe('owner hosts: IP literals in every form the URL parser accepts are refused (review fix)', () => {
  const IP_FORMS = ['127.0.0.0x1', '0x7f.0x1', '0.0.0.0x0', '1.2.3.0x4', '1.1.1.0x', '0x7f000001', '2130706433', '017700000001', '127.1', '1.2.3.4',
    '[::1]', '::1', '0X7F.0X1', '1.2.3.0X4', '1.2.3.04', '1.2.3.4.5', '10.0.0.0x', 'a.0x', 'a.0x7f', 'a.017', 'a.1'];
  const GOOD = ['imap.fastmail.com', 'caldav.fastmail.com', 'mail.example.co.uk', '1and1.example.com', 'mail.example.x1', 'x.0xyz', 'a-b.example.org'];

  it('checkOwnerHost: every IP form is host_invalid; ordinary names pass; the existing rejections stay', () => {
    for (const h of IP_FORMS) expect(checkOwnerHost(h, 'bridge.test'), h).toBe('host_invalid');
    for (const h of GOOD) expect(checkOwnerHost(h, 'bridge.test'), h).toBeNull();
    expect(checkOwnerHost('a.b', '')).toBeNull();
    for (const h of ['user@imap.example.net', 'imap.example.net:993', 'IMAP.example.net', 'imap.example.net.', 'imap']) expect(checkOwnerHost(h, '')).toBe('host_invalid');
    for (const h of ['localhost', 'x.local', 'x.internal', '1.0.0.127.in-addr.arpa', 'x.workers.dev', 'bridge.test', 'a.bridge.test']) expect(checkOwnerHost(h, 'bridge.test'), h).toBe('host_forbidden');
  });

  it('checkOwnerUrl refuses the same forms', () => {
    for (const h of IP_FORMS) expect(checkOwnerUrl(`https://${h}/`, ''), h).toBe('host_invalid');
    for (const h of GOOD) expect(checkOwnerUrl(`https://${h}/dav/`, ''), h).toBeNull();
  });

  it('in every owner-configured position: IMAP host, SMTP host, CalDAV root, CardDAV root, each extra host', () => {
    const positions: [string, (h: string) => unknown, string][] = [
      ['imapHost', (h) => withBinding('mail', { connector: 'imap', settings: { imapHost: h, smtpHost: 'smtp.example.net' } }), 'mail'],
      ['smtpHost', (h) => withBinding('mail', { connector: 'imap', settings: { imapHost: 'imap.example.net', smtpHost: h } }), 'mail'],
      ['caldav root', (h) => withBinding('calendar', { connector: 'caldav', settings: { root: `https://${h}/` } }), 'calendar'],
      ['carddav root', (h) => withBinding('contacts', { connector: 'carddav', settings: { root: `https://${h}/` } }), 'contacts'],
      ['caldav extra host', (h) => withBinding('calendar', { connector: 'caldav', settings: { root: 'https://caldav.example.net/', extraHosts: ['ok.example.net', h] } }), 'calendar'],
      ['carddav extra host', (h) => withBinding('contacts', { connector: 'carddav', settings: { root: 'https://carddav.example.net/', extraHosts: [h] } }), 'contacts'],
    ];
    for (const [name, make, category] of positions) {
      for (const h of IP_FORMS) {
        const m = build(make(h));
        expect(m.issues, `${name} ${h}`).toEqual([{ code: 'host_invalid', account: 'icloud', category }]);
        expect(m.accounts[0]!.services, `${name} ${h}`).toEqual({});
      }
      for (const h of GOOD) {
        const m = build(make(h));
        expect(m.issues, `${name} ${h}`).toEqual([]);
        expect(Object.keys(m.accounts[0]!.services), `${name} ${h}`).toEqual([category]);
      }
    }
  });
});

describe('config-supplied keys never read the prototype chain (review fix)', () => {
  const corp = WORKED_EXAMPLE.oauthApps.corp;
  const acctFor = (app: string) => ({ id: 'wk', label: 'W', tags: ['work'], auth: { kind: 'oauth2', app }, services: { mail: { connector: 'graph-mail' } } });

  it('app names constructor, __proto__, toString, hasOwnProperty: no app is found; `constructor` is oauth_app_unknown', () => {
    const unknown = build({ version: 1, tags: TAGS, oauthApps: {}, accounts: [acctFor('constructor')] });
    expect(unknown.accounts).toEqual([]);
    expect(unknown.issues).toEqual([{ code: 'oauth_app_unknown', account: 'wk' }]);
    for (const app of ['__proto__', 'toString', 'hasOwnProperty', 'valueOf', 'isPrototypeOf']) {
      const m = build({ version: 1, tags: TAGS, oauthApps: {}, accounts: [acctFor(app)] });
      expect(m.accounts, app).toEqual([]);                                     // not a valid app name at all
      expect(m.issues, app).toEqual([{ code: 'config_invalid', account: 'wk' }]);
    }
  });

  it('an app literally named `constructor` works when declared (an own property, never the inherited one)', () => {
    const m = build({ version: 1, tags: TAGS, oauthApps: { constructor: corp }, accounts: [acctFor('constructor')] });
    expect(m.issues).toEqual([]);
    expect(m.accounts[0]!.services.mail).toMatchObject({ connector: 'graph-mail', secret: 'M365_CLIENT_SECRET' });
    // ...and an account asking for a different inherited name still finds nothing.
    expect(build({ version: 1, tags: TAGS, oauthApps: { constructor: corp }, accounts: [{ ...acctFor('corp') }] }).issues).toEqual([{ code: 'oauth_app_unknown', account: 'wk' }]);
  });

  it('own app keys named __proto__ / toString are invalid apps and pollute nothing', () => {
    const apps = JSON.parse('{"__proto__": {"provider":"microsoft"}, "toString": {"provider":"google"}}') as Record<string, unknown>;
    const m = build({ version: 1, tags: TAGS, oauthApps: apps, accounts: [] });
    expect(m.issues.filter((i) => i.code === 'oauth_app_invalid')).toHaveLength(1);   // deduplicated
    expect(m.oauthApps).toEqual({});
    expect(({} as Record<string, unknown>).provider).toBeUndefined();
  });

  it('tags, connectors and categories named after Object.prototype members are plain unknowns', () => {
    expect(build(one({ tags: ['constructor'] })).issues).toEqual([{ code: 'tag_undeclared', account: 'icloud' }]);
    expect(build(one({ tags: ['constructor'] }, { tags: { ...TAGS, constructor: {} } })).issues).toEqual([]);
    expect(build(withBinding('mail', { connector: 'constructor' })).issues).toEqual([{ code: 'connector_unknown', account: 'icloud', category: 'mail' }]);
    expect(build(withBinding('mail', { connector: 'hasOwnProperty' })).issues).toEqual([{ code: 'connector_unknown', account: 'icloud', category: 'mail' }]);
    expect(build(withBinding('constructor', { connector: 'icloud-mail' })).issues).toEqual([{ code: 'connector_category_mismatch', account: 'icloud' }]);
    expect(build(withBinding('mail', { connector: 'imap', settings: JSON.parse('{"__proto__":{"x":1},"imapHost":"imap.example.net","smtpHost":"smtp.example.net"}') })).issues)
      .toEqual([{ code: 'connector_settings_invalid', account: 'icloud', category: 'mail' }]);
  });
});

describe('only plain objects are objects (review fix)', () => {
  class Pol { readOnly = true; }
  const NOT_PLAIN: [string, () => unknown][] = [
    ['a Map', () => new Map([['readOnly', true]])],
    ['a class instance', () => new Pol()],
    ['an object with a custom prototype carrying readOnly', () => Object.create({ readOnly: true }) as unknown],
    ['an object literal with __proto__ carrying readOnly', () => ({ __proto__: { readOnly: true } })],
    ['an array', () => []],
    ['a Date', () => new Date(0)],
  ];

  it.each(NOT_PLAIN)('policy position: %s → policy_invalid and read-only forced (account, tag and global levels)', (_n, make) => {
    const acct = build(one({ policy: make() }));
    expect(acct.issues).toEqual([{ code: 'policy_invalid', account: 'icloud' }]);
    expect(acct.accounts[0]!.policy.readOnly).toBe(true);
    const tag = build(one({}, { tags: { ...TAGS, work: { policy: make() } } }));
    expect(tag.issues).toEqual([{ code: 'policy_invalid', tag: 'work' }]);
    expect(tag.tags.work!.policy!.readOnly).toBe(true);
    const glob = build(one({}, { global: { policy: make() } }));
    expect(glob.issues).toEqual([{ code: 'policy_invalid' }]);
    expect(glob.global.policy.readOnly).toBe(true);
    expect(parsePolicy(make(), () => undefined).readOnly).toBe(true);
    // dailyCaps inside a policy is the same position.
    const caps = build(one({ policy: { dailyCaps: make() } }));
    expect(caps.issues).toEqual([{ code: 'policy_invalid', account: 'icloud' }]);
    expect(caps.accounts[0]!.policy.readOnly).toBe(true);
  });

  it('plain objects (literal, null prototype) are unchanged: an own readOnly is read', () => {
    expect(build(one({ policy: { readOnly: true } })).accounts[0]!.policy.readOnly).toBe(true);
    const nullProto = Object.assign(Object.create(null) as Record<string, unknown>, { readOnly: true });
    const m = build(one({ policy: nullProto }));
    expect(m.issues).toEqual([]);
    expect(m.accounts[0]!.policy.readOnly).toBe(true);
  });

  it.each(NOT_PLAIN)('settings position: %s → connector_settings_invalid, binding absent', (_n, make) => {
    const m = build(withBinding('mail', { connector: 'icloud-mail', settings: make() }));
    expect(m.issues).toEqual([{ code: 'connector_settings_invalid', account: 'icloud', category: 'mail' }]);
    expect(m.accounts[0]!.services).toEqual({});
  });

  it('settings: null is not "absent"; undefined and {} are', () => {
    expect(build(withBinding('mail', { connector: 'icloud-mail', settings: null })).issues)
      .toEqual([{ code: 'connector_settings_invalid', account: 'icloud', category: 'mail' }]);
    expect(build(withBinding('mail', { connector: 'icloud-mail', settings: undefined })).issues).toEqual([]);
    expect(build(withBinding('mail', { connector: 'icloud-mail', settings: {} })).issues).toEqual([]);
  });

  it('accounts, bindings and OAuth apps that are not plain objects are refused like any other malformed item', () => {
    const acct = one().accounts as Record<string, unknown>[];
    expect(build({ ...one(), accounts: [new Map(acct[0] ? Object.entries(acct[0]) : [])] }).issues).toEqual([{ code: 'account_id_invalid' }]);
    expect(build({ ...one(), accounts: [Object.create(acct[0]!) as unknown] }).issues).toEqual([{ code: 'account_id_invalid' }]);
    expect(build(withBinding('mail', Object.create({ connector: 'icloud-mail' }) as unknown)).issues)
      .toEqual([{ code: 'connector_unknown', account: 'icloud', category: 'mail' }]);
    const app = Object.create(WORKED_EXAMPLE.oauthApps.corp) as unknown;
    const m = build({ version: 1, tags: TAGS, oauthApps: { corp: app }, accounts: [] });
    expect(m.issues).toEqual([{ code: 'oauth_app_invalid' }]);
  });
});

describe('a bad global fan-out cap is its own issue and never fails the file (review fix)', () => {
  const BAD: unknown[] = [1.5, 0.5, -1, -0, 0, 13, 12.0000001, 1e9, Number.NaN, Infinity, -Infinity, '8', '', null, true, false, {}, [], [8]];

  it.each(BAD.map((v) => [String(typeof v === 'object' ? JSON.stringify(v) : v), v] as const))('%s → fanout_cap_invalid, default 8, the rest of the file still validated', (_n, v) => {
    const m = build(one({ policy: { readOnly: 'bad' } }, { global: { fanout: { maxAccounts: v } } }));
    expect(m.mode).toBe('declared');
    expect(m.global.fanoutMaxAccounts).toBe(8);
    expect(m.issues).toEqual([{ code: 'fanout_cap_invalid' }, { code: 'policy_invalid', account: 'icloud' }]);
    expect(m.accounts).toHaveLength(1);
    expect(m.accounts[0]!.services.mail).toBeDefined();
  });

  it('the bounds 1 and 12 and the default are accepted; a bad cap also reports in synthesis mode', () => {
    for (const n of [1, 12, 8, 5]) expect(build(one({}, { global: { fanout: { maxAccounts: n } } })).global.fanoutMaxAccounts).toBe(n);
    const m = build({ version: 1, tags: {}, accounts: [], global: { fanout: { maxAccounts: 1.5 } } });
    expect(m.mode).toBe('synthesized');
    expect(m.issues).toEqual([{ code: 'fanout_cap_invalid' }]);
    expect(m.global.fanoutMaxAccounts).toBe(8);
  });

  it('a malformed fanout object itself (not a cap) is still a whole-file config_invalid', () => {
    expect(build({ version: 1, tags: {}, accounts: [], global: { fanout: { other: 1 } } }).mode).toBe('invalid');
    expect(build({ version: 1, tags: {}, accounts: [], global: { fanout: 5 } }).mode).toBe('invalid');
  });
});

describe('the secret-name rule (GATEWAY-DESIGN §7.4)', () => {
  const env = cleanEnv({ GOOD_SECRET: 'v', EMPTY_SECRET: '', NUMBER_SECRET: 5, OBJ_SECRET: {} });

  it('refuses every binding name, every CONFIG_VARS entry and both reserved secrets, even when set in env', () => {
    for (const n of [...RESERVED_BINDING_NAMES, ...CONFIG_VARS, ...RESERVED_SECRET_NAMES]) {
      expect(checkSecretName(n, cleanEnv({ [n]: 'set' })), n).toBe('secret_reserved');
    }
    expect(RESERVED_BINDING_NAMES).toEqual(['OAUTH_KV', 'STATE', 'RL_MCP', 'RL_AUTH', 'OAUTH_PROVIDER']);
    expect(RESERVED_SECRET_NAMES).toEqual(['SETUP_TOKEN', 'LINKED_TOKEN_KEY']);
  });

  it('requires the pattern and a non-empty string value', () => {
    expect(checkSecretName('GOOD_SECRET', env)).toBeNull();
    expect(checkSecretName('APPLE_APP_PASSWORD', env)).toBeNull();
    expect(checkSecretName('EMPTY_SECRET', env)).toBe('secret_missing');
    expect(checkSecretName('NUMBER_SECRET', env)).toBe('secret_missing');
    expect(checkSecretName('OBJ_SECRET', env)).toBe('secret_missing');
    expect(checkSecretName('ABSENT_SECRET', env)).toBe('secret_missing');
    for (const n of ['', 'AB', 'a_SECRET', '_ABC', `A${'B'.repeat(64)}`, 'ABC-D', 'ÄBC', 7, null, undefined]) {
      expect(checkSecretName(n, env), String(n)).toBe('secret_name_invalid');
    }
    expect(checkSecretName('GOOD_SECRET', env, ['GOOD_SECRET'])).toBe('secret_reserved');
  });
});

describe('issues never carry a configured value (canary)', () => {
  it('CANARY in every configurable field never appears in the issues; issues carry only the allowed keys', () => {
    const C = 'CANARY7';
    const lc = 'canary7';
    const acct = (id: string, over: Record<string, unknown>) => ({ id, label: 'L', tags: ['personal'], auth: PW, services: { mail: { connector: 'icloud-mail' } }, ...over });
    const literal = {
      version: 1,
      global: { policy: { outboundAllowlist: [`${C}@x`], [C]: 1, dailyCaps: { [C]: 1 } } },
      tags: { personal: { description: C, policy: { outboundAllowlist: [C], readOnly: C } }, work: {} },
      oauthApps: { [C]: { provider: 'microsoft', tenant: C, clientId: C, clientSecret: C }, good: { provider: 'microsoft', tenant: lc, clientId: C, clientSecret: `${C}_S` } },
      accounts: [
        { id: C, label: C, tags: [C], auth: { kind: 'password', username: C, secret: C }, services: {} },
        acct('a1', { label: C.repeat(20) }),
        acct('a2', { tags: [lc] }),
        acct('a3', { tags: [C] }),
        acct('a4', { address: C }),
        acct('a5', { selfAliases: [C] }),
        acct('a6', { timeZone: C }),
        acct('a7', { auth: { kind: 'password', username: C, secret: `${C}_SECRET` } }),
        acct('a8', { auth: { kind: 'password', username: C, secret: C.toLowerCase() } }),
        acct('a9', { auth: { kind: 'oauth2', app: lc } }),
        acct('a10', { auth: { kind: 'oauth2', app: 'good' } }),
        acct('a11', { policy: { outboundAllowlist: [C], dailyCaps: { send: C, [lc]: 1 }, [C]: true } }),
        acct('a12', { services: { [C]: { connector: C } } }),
        acct('a13', { services: { mail: { connector: C } } }),
        acct('a14', { services: { mail: { connector: 'imap', settings: { imapHost: `${lc}.local`, smtpHost: C } } } }),
        acct('a15', { services: { mail: { connector: 'imap', settings: { imapHost: C, smtpHost: C } } } }),
        acct('a16', { services: { calendar: { connector: 'caldav', settings: { root: `https://${C}/`, extraHosts: [C] } } } }),
        acct('a17', { services: { mail: { connector: 'icloud-mail', settings: { mailboxOverrides: { [C]: C } }, tags: [C], auth: { secret: C } } } }),
        acct('a18', { services: { mail: { connector: 'icloud-mail', auth: { username: C, secret: `${C}_X` } } } }),
        acct('a19', { services: { mail: { connector: 'icloud-mail', ops: { [C]: true } } } }),
        acct('a20', { [C]: C }),
        acct('a21', { services: { mail: { connector: 'icloud-mail', settings: { maxConnections: C } } } }),
      ],
    };
    const env = cleanEnv({ OUTBOUND_ALLOWLIST: C, LIMIT_SEND_PER_DAY: C, CAP_MAIL_READ: C, MAILBOX_OVERRIDES: C, MAIL_ADDRESS: C, PUBLIC_HOSTNAME: `${lc}.example` });
    const m = build(literal, env);
    expect(m.issues.length).toBeGreaterThan(20);
    const dump = JSON.stringify(m.issues);
    expect(dump.toLowerCase()).not.toContain(lc);
    const declared = new Set(Object.keys(m.tags));
    for (const i of m.issues as ConfigIssue[]) {
      for (const k of Object.keys(i)) expect(['code', 'account', 'category', 'tag', 'variable']).toContain(k);
      if (i.account !== undefined) expect(AccountIdZ.safeParse(i.account).success).toBe(true);
      if (i.tag !== undefined) expect(declared.has(i.tag)).toBe(true);
      if (i.variable !== undefined) expect(CONFIG_VARS as readonly string[]).toContain(i.variable);
    }
  });
});

describe('getGatewayConfig: memo and the test seam', () => {
  afterEach(() => __setGatewayConfigForTest(null));

  const fastmail = {
    version: 1, tags: { personal: {} },
    accounts: [{ id: 'fastmail', label: 'F', tags: ['personal'], auth: { kind: 'password', username: 'u', secret: 'FASTMAIL_MAIL_PASSWORD' },
      services: { mail: { connector: 'imap', settings: { imapHost: 'imap.fastmail.com', smtpHost: 'smtp.fastmail.com' } } } }],
  };

  it('reuses the model while nothing changes; re-parses on a new override and on a change in secret presence', () => {
    __setGatewayConfigForTest(clone(fastmail));
    const without = cleanEnv({ FASTMAIL_MAIL_PASSWORD: undefined });
    const a = getGatewayConfig(without);
    expect(a.accounts[0]!.services).toEqual({});
    expect(getGatewayConfig(cleanEnv({ FASTMAIL_MAIL_PASSWORD: undefined }))).toBe(a);
    // The secret appears: same Config object (FASTMAIL_MAIL_PASSWORD is not a Config input), yet the model is rebuilt.
    const b = getGatewayConfig(cleanEnv());
    expect(b).not.toBe(a);
    expect(b.accounts[0]!.services.mail).toBeDefined();
    expect(getGatewayConfig(cleanEnv())).toBe(b);
    __setGatewayConfigForTest(clone(fastmail));
    const c = getGatewayConfig(cleanEnv());
    expect(c).not.toBe(b);
    expect(c).toEqual(b);
    // A change in a Config input re-parses too.
    expect(getGatewayConfig(cleanEnv({ OWNER_TIMEZONE: 'Europe/Rome' }))).not.toBe(c);
  });

  it('null restores the shipped file', () => {
    __setGatewayConfigForTest({ version: 99 });
    expect(getGatewayConfig(cleanEnv()).issues).toEqual([{ code: 'config_invalid' }]);
    __setGatewayConfigForTest(null);
    const m = getGatewayConfig(cleanEnv({ MAIL_ADDRESS: 'owner@icloud.com' }));
    expect(m.mode).toBe('synthesized');
    expect(m.issues).toEqual([]);
  });

  it('never throws for any literal; only the seam\'s forced failure throws', () => {
    for (const lit of [undefined, 0, [], { version: 1, tags: null, accounts: [] }, new Proxy({}, { get: () => { throw new Error('x'); } })]) {
      __setGatewayConfigForTest(lit === undefined ? { v: undefined } : lit);
      expect(() => getGatewayConfig(cleanEnv())).not.toThrow();
    }
    __setGatewayConfigForTest(null, new TypeError('forced'));
    expect(() => getGatewayConfig(cleanEnv())).toThrow(TypeError);
  });
});

// P2: the policy phase reads the model; the shipped file must stay policy-free, because account_info and the owner page
// still display today's Config (its allowlist and limits), which is only what the services enforce while the file
// declares no global or tag policy.
describe('the shipped config file declares no global or tag policy (P2)', () => {
  it('has no global policy and no tag policy', async () => {
    const shipped = (await import('../../../src/config/pyramid.config')).default as unknown as {
      global?: { policy?: unknown }; tags: Record<string, { policy?: unknown }>; accounts: readonly unknown[];
    };
    expect(shipped.global?.policy).toBeUndefined();
    for (const [tag, t] of Object.entries(shipped.tags)) expect(t.policy, tag).toBeUndefined();
    expect(shipped.accounts).toEqual([]);
    const m = getGatewayConfig(cleanEnv({ MAIL_ADDRESS: 'owner@icloud.com' }));
    expect(m.global.policy).toMatchObject({ readOnly: false, draftOnly: false, dailyCaps: {} });
    for (const t of Object.values(m.tags)) expect(t.policy).toBeNull();
  });
});

describe('getGatewayConfigFor (P2): the model of a given Config, sharing the memo and the test seam', () => {
  afterEach(() => __setGatewayConfigForTest(null));

  it('shares the memo with getGatewayConfig for the same Config object, and rebuilds for another', () => {
    const env = cleanEnv({ MAIL_ADDRESS: 'owner@icloud.com', DAV_USERNAME: 'owner@example.com', APPLE_APP_PASSWORD: 'pw-value-x' });
    const a = getGatewayConfig(env);
    expect(getGatewayConfigFor(env, getConfig(env))).toBe(a);
    const other = parseConfig(env);
    const b = getGatewayConfigFor(env, other);
    expect(b).not.toBe(a);
    expect(b).toEqual(a);
    expect(getGatewayConfigFor(env, other)).toBe(b);
    // Run 2 (S2): one memo entry per Config object (the deployment Config and each settings overlay alternate per
    // request), so building `b` did not evict `a`.
    expect(getGatewayConfigFor(env, getConfig(env))).toBe(a);
  });

  it('derives the accounts from the Config it is given', () => {
    const env = cleanEnv({ MAIL_ADDRESS: 'owner@icloud.com', APPLE_APP_PASSWORD: 'pw-value-x' });
    const narrowed = parseConfig({ ...env, OUTBOUND_ALLOWLIST: 'friend@example.org', LIMIT_SEND_PER_DAY: '4' } as unknown as Env);
    const m = getGatewayConfigFor(env, narrowed);
    expect(m.global.policy.outboundAllowlist).toEqual(['friend@example.org']);
    expect(m.accounts.find((x) => x.id === 'icloud')!.policy.dailyCaps).toEqual({ send: 4 });
  });

  it('honours the test seam: an override literal and a forced failure', () => {
    const env = cleanEnv();
    __setGatewayConfigForTest({ version: 99 });
    expect(getGatewayConfigFor(env, parseConfig(env)).mode).toBe('invalid');
    __setGatewayConfigForTest(null, new TypeError('forced'));
    expect(() => getGatewayConfigFor(env, parseConfig(env))).toThrow(TypeError);
    __setGatewayConfigForTest(null);
    expect(getGatewayConfigFor(env, parseConfig(env)).mode).toBe('synthesized');
  });
});

describe('per-protocol usernames (P4c): smtpUsername on a binding in declared mode', () => {
  const CAL = { connector: 'icloud-calendar' };
  const FM_IMAP = { connector: 'imap', settings: { imapHost: 'imap.fastmail.com', smtpHost: 'smtp.fastmail.com' } };

  it('absent: null on every binding (null = use the binding username); the username is unchanged', () => {
    const m = build(WORKED_EXAMPLE);
    for (const a of m.accounts) for (const b of Object.values(a.services)) expect(b!.smtpUsername, `${a.id} ${b!.category}`).toBeNull();
    expect(m.accounts[0]!.services.mail).toMatchObject({ username: 'me@example.com', smtpUsername: null });
  });

  it('accepted on a password binding of a connector that sends (icloud-mail, imap), alone or beside a per-binding username', () => {
    const own = build(withBinding('mail', { connector: 'icloud-mail', auth: { smtpUsername: 'smtp-login@example.com' } }));
    expect(own.issues).toEqual([]);
    expect(own.accounts[0]!.services.mail).toMatchObject({ username: 'me@example.com', smtpUsername: 'smtp-login@example.com', secret: 'APPLE_APP_PASSWORD' });
    const both = build(withBinding('mail', { connector: 'icloud-mail', auth: { username: 'imap-login', smtpUsername: 'smtp-login@example.com', secret: 'FASTMAIL_MAIL_PASSWORD' } }));
    expect(both.issues).toEqual([]);
    expect(both.accounts[0]!.services.mail).toMatchObject({ username: 'imap-login', smtpUsername: 'smtp-login@example.com', secret: 'FASTMAIL_MAIL_PASSWORD' });
    const imap = build(withBinding('mail', { ...FM_IMAP, auth: { smtpUsername: 'x' } }));
    expect(imap.issues).toEqual([]);
    expect(imap.accounts[0]!.services.mail).toMatchObject({ connector: 'imap', smtpUsername: 'x' });
    // The username syntax: 1..254 characters.
    expect(build(withBinding('mail', { connector: 'icloud-mail', auth: { smtpUsername: 'a'.repeat(254) } })).accounts[0]!.services.mail!.smtpUsername).toHaveLength(254);
  });

  it('config_invalid (binding absent, the rest of the account kept) for a bad value: the username syntax rules', () => {
    for (const bad of ['', 'a'.repeat(255), 5, null, true, ['x'], { v: 'x' }]) {
      const m = build(one({ services: { mail: { connector: 'icloud-mail', auth: { smtpUsername: bad } }, calendar: CAL } }));
      expect(m.accounts[0]!.services.mail, JSON.stringify(bad)).toBeUndefined();
      expect(m.accounts[0]!.services.calendar).toBeDefined();
      expect(m.issues).toEqual([{ code: 'config_invalid', account: 'icloud', category: 'mail' }]);
    }
  });

  it('config_invalid on a binding whose connector cannot send (calendar, contacts, caldav, carddav): fails closed, value never echoed', () => {
    const cases: [string, Record<string, unknown>][] = [
      ['calendar', { connector: 'icloud-calendar' }], ['contacts', { connector: 'icloud-contacts' }],
      ['calendar', { connector: 'caldav', settings: { root: 'https://caldav.fastmail.com/' } }],
      ['contacts', { connector: 'carddav', settings: { root: 'https://carddav.fastmail.com/' } }],
    ];
    for (const [category, binding] of cases) {
      const m = build(one({ services: { mail: { connector: 'icloud-mail' }, [category]: { ...binding, auth: { smtpUsername: 'STRAYCANARY' } } } }));
      expect(m.accounts[0]!.services[category as 'calendar'], `${category} ${String(binding.connector)}`).toBeUndefined();
      expect(m.accounts[0]!.services.mail).toBeDefined();
      expect(m.issues).toEqual([{ code: 'config_invalid', account: 'icloud', category }]);
      expect(JSON.stringify(m.issues).toLowerCase()).not.toContain('straycanary');
    }
    // The same binding without it is accepted (the stray field alone decides).
    expect(build(withBinding('calendar', CAL)).issues).toEqual([]);
  });

  it('an OAuth account cannot carry one (any binding auth there is auth_kind_mismatch, as before)', () => {
    const m = build({ version: 1, tags: TAGS, oauthApps: { corp: WORKED_EXAMPLE.oauthApps.corp },
      accounts: [{ id: 'm365', label: 'W', tags: ['work'], auth: { kind: 'oauth2', app: 'corp' },
        services: { mail: { connector: 'graph-mail', auth: { smtpUsername: 'x@corp.example' } } } }] });
    expect(m.accounts[0]!.services).toEqual({});
    expect(m.issues).toEqual([{ code: 'auth_kind_mismatch', account: 'm365', category: 'mail' }]);
  });

  it('never echoed in an issue (canary across every failure path that sees it)', () => {
    const C = 'smtpcanary9';
    const m = build({ version: 1, tags: TAGS, accounts: [
      { id: 'a1', label: 'L', tags: ['personal'], auth: PW, services: { calendar: { connector: 'icloud-calendar', auth: { smtpUsername: C } } } },
      { id: 'a2', label: 'L', tags: ['personal'], auth: PW, services: { mail: { connector: 'icloud-mail', auth: { smtpUsername: C.repeat(30) } } } },
      { id: 'a3', label: 'L', tags: ['personal'], auth: PW, services: { mail: { connector: 'icloud-mail', auth: { smtpUsername: C, [C]: C } } } },
      { id: 'a4', label: 'L', tags: ['personal'], auth: PW, services: { mail: { connector: 'icloud-mail', auth: { smtpUsername: C, secret: C } } } },
    ] });
    expect(m.issues.length).toBe(4);
    expect(JSON.stringify(m.issues).toLowerCase()).not.toContain(C);
  });
});

describe('owner URLs: printable ASCII only, anywhere in the URL (D4c-0 polish)', () => {
  // Every character outside U+0021-U+007E: C0 controls, space, DEL, C1 controls, and a sample of non-ASCII (NBSP, soft
  // hyphen, zero-width space, the line separators, bidi overrides, BOM, a Latin letter, a CJK letter, an astral emoji).
  const BAD_CPS = [
    ...Array.from({ length: 0x21 }, (_, i) => i), 0x7f, ...Array.from({ length: 0x20 }, (_, i) => 0x80 + i),
    0xa0, 0xad, 0xe9, 0x200b, 0x2028, 0x2029, 0x202e, 0x2066, 0xfeff, 0x4e2d, 0x1f600,
  ];
  const at = (cp: number): string[] => {
    const c = String.fromCodePoint(cp);
    return [`https://dav.example.net/dav/${c}`, `https://dav.example.net/${c}x/`, `https://dav.example.net/a${c}b.ics`,
      `https://dav.example.net${c}/`, `${c}https://dav.example.net/`, `https://dav.example.net/${c}`];
  };

  it('checkOwnerUrl refuses a control or non-printable-ASCII character in any position with host_invalid', () => {
    for (const cp of BAD_CPS) for (const u of at(cp)) expect(checkOwnerUrl(u, 'bridge.test'), `U+${cp.toString(16)}`).toBe('host_invalid');
  });

  it('a path of every printable ASCII character except ? and # is still accepted, as are the usual DAV roots', () => {
    let path = '';
    for (let cp = 0x21; cp <= 0x7e; cp++) if (cp !== 0x3f && cp !== 0x23) path += String.fromCharCode(cp);
    expect(checkOwnerUrl(`https://dav.example.net/${path}`, 'bridge.test')).toBeNull();
    for (const u of ['https://caldav.fastmail.com/dav/', 'https://dav.example.net/remote.php/dav/', 'https://dav.example.net', 'https://dav.example.net/%E9t%C3%A9/']) {
      expect(checkOwnerUrl(u, 'bridge.test'), u).toBeNull();
    }
    // The other refusals are unchanged.
    for (const u of ['http://dav.example.net/', 'https://u@dav.example.net/', 'https://dav.example.net:443/', 'https://dav.example.net/?q', 'https://dav.example.net/#f']) {
      expect(checkOwnerUrl(u, 'bridge.test'), u).toBe('host_invalid');
    }
    expect(checkOwnerUrl('https://x.workers.dev/', 'bridge.test')).toBe('host_forbidden');
  });

  it('in a declared config: a CalDAV or CardDAV root with such a character drops the binding with host_invalid', () => {
    for (const [category, connector] of [['calendar', 'caldav'], ['contacts', 'carddav']] as const) {
      for (const cp of [0x00, 0x01, 0x09, 0x0a, 0x0d, 0x1b, 0x7f, 0x85, 0x200b, 0x202e]) {
        const root = `https://dav.example.net/dav/${String.fromCodePoint(cp)}/`;
        const m = build(withBinding(category, { connector, settings: { root } }));
        expect(m.issues, `${connector} U+${cp.toString(16)}`).toEqual([{ code: 'host_invalid', account: 'icloud', category }]);
        expect(m.accounts[0]!.services, `${connector} U+${cp.toString(16)}`).toEqual({});
      }
      const ok = build(withBinding(category, { connector, settings: { root: 'https://dav.example.net/dav/' } }));
      expect(ok.issues).toEqual([]);
      expect(Object.keys(ok.accounts[0]!.services)).toEqual([category]);
    }
  });

  it('never echoes the URL in an issue', () => {
    const C = 'urlcanary7';
    const m = build({ version: 1, tags: TAGS, accounts: [
      { id: 'a1', label: 'L', tags: ['personal'], auth: PW, services: { calendar: { connector: 'caldav', settings: { root: `https://${C}.example.net/${C}${String.fromCharCode(1)}` } } } },
      { id: 'a2', label: 'L', tags: ['personal'], auth: PW, services: { contacts: { connector: 'carddav', settings: { root: `https://${C}.example.net/${C}${String.fromCodePoint(0x202e)}` } } } },
    ] });
    expect(m.issues.map((i) => i.code)).toEqual(['host_invalid', 'host_invalid']);
    expect(JSON.stringify(m.issues).toLowerCase()).not.toContain(C);
  });
});
