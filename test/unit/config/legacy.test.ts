// Legacy safety variables once accounts are declared (GATEWAY-DESIGN §7.6, SEC-102): every one still present keeps
// restricting, as a layer the policy phase folds into the meet; "true" switches add nothing; MAILBOX_OVERRIDES keeps
// assigning folder roles to the icloud mail binding; declaring accounts can never loosen a legacy setting.
import { describe, expect, it } from 'vitest';
import { buildGatewayConfig, legacyLayer } from '../../../src/config/load';
import { QUOTA_ACTIONS, QUOTA_LIMIT_FIELDS, type GatewayBinding, type GatewayConfig, type LegacyLayer, type OpClass,
  type QuotaAction } from '../../../src/config/schema';
import { DAILY_CAP_SETTINGS, FAMILIES, parseConfig, type Family } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { randomEnvs, stubBindings, WORKED_EXAMPLE_SECRETS } from './helpers';

const env = (over: Record<string, unknown> = {}): Env =>
  ({ ...stubBindings(), PUBLIC_HOSTNAME: 'bridge.test', ...WORKED_EXAMPLE_SECRETS, M365_CLIENT_SECRET: 's', GMAIL_CLIENT_SECRET: 's', ...over }) as unknown as Env;
const layerOf = (e: Env): LegacyLayer => legacyLayer(e, parseConfig(e));

const PW = { kind: 'password', username: 'me@example.com', secret: 'APPLE_APP_PASSWORD' } as const;
const ALL = { read: true, write: true, send: true };
const RW = { read: true, write: true };
/** A permissive declared config: every op the connectors support, no policy anywhere. */
const PERMISSIVE = {
  version: 1, tags: { personal: {}, work: {} },
  oauthApps: {
    corp: { provider: 'microsoft', tenant: '00000000-0000-0000-0000-000000000000', clientId: '11111111-1111-1111-1111-111111111111', clientSecret: 'M365_CLIENT_SECRET' },
    google: { provider: 'google', clientId: '1234567890-abc.apps.googleusercontent.com', clientSecret: 'GMAIL_CLIENT_SECRET' },
  },
  accounts: [
    { id: 'icloud', label: 'iCloud', tags: ['personal'], auth: PW, services: {
      mail: { connector: 'icloud-mail', ops: ALL }, calendar: { connector: 'icloud-calendar', ops: RW }, contacts: { connector: 'icloud-contacts', ops: RW } } },
    { id: 'm365', label: 'W', tags: ['work'], auth: { kind: 'oauth2', app: 'corp' }, services: { mail: { connector: 'graph-mail', ops: { read: true } } } },
    { id: 'gmail', label: 'G', tags: ['work'], auth: { kind: 'oauth2', app: 'google' }, services: { mail: { connector: 'gmail-mail', ops: { read: true } } } },
  ],
};

/** The meet the policy phase will compute for one binding op (test-side reference: declared op AND the layer). */
function opAfterLayer(b: GatewayBinding, op: OpClass, layer: LegacyLayer): boolean {
  if (!b.ops[op]) return false;
  if (layer.opsOff.some((x) => x.category === b.category && x.op === op)) return false;
  return !(op === 'read' && layer.connectorReadOff.includes(b.connector));
}
function capAfterLayer(declared: number | undefined, layer: LegacyLayer, a: QuotaAction): number | undefined {
  const l = layer.dailyCaps[a];
  if (declared === undefined) return l;
  return l === undefined ? declared : Math.min(declared, l);
}
function allowlistAfterLayer(declared: readonly string[] | null, layer: LegacyLayer): readonly string[] | null {
  const l = layer.outboundAllowlist;
  if (l === null) return declared;
  const base = l.invalid ? [] : l.addresses;
  return declared === null ? base : declared.filter((x) => base.includes(x));
}

const FAMILY_OP: Readonly<Record<Family, readonly [string, 'mail' | 'calendar' | 'contacts', OpClass]>> = {
  'mail.read': ['icloud', 'mail', 'read'], 'mail.write': ['icloud', 'mail', 'write'], 'mail.send': ['icloud', 'mail', 'send'],
  'calendar.read': ['icloud', 'calendar', 'read'], 'calendar.write': ['icloud', 'calendar', 'write'],
  'contacts.read': ['icloud', 'contacts', 'read'], 'contacts.write': ['icloud', 'contacts', 'write'],
  'm365.mail.read': ['m365', 'mail', 'read'], 'gmail.mail.read': ['gmail', 'mail', 'read'],
};
const FLAG_VAR: Readonly<Record<Family, string>> = {
  'mail.read': 'CAP_MAIL_READ', 'mail.write': 'CAP_MAIL_WRITE', 'mail.send': 'CAP_MAIL_SEND', 'calendar.read': 'CAP_CALENDAR_READ',
  'calendar.write': 'CAP_CALENDAR_WRITE', 'contacts.read': 'CAP_CONTACTS_READ', 'contacts.write': 'CAP_CONTACTS_WRITE',
  'm365.mail.read': 'CAP_M365_MAIL_READ', 'gmail.mail.read': 'CAP_GMAIL_MAIL_READ',
};

describe('each legacy safety variable: absent, empty, valid, invalid', () => {
  it('OUTBOUND_ALLOWLIST: absent adds nothing; empty means nobody; valid is the list; invalid is invalid', () => {
    expect(layerOf(env()).outboundAllowlist).toBeNull();
    expect(layerOf(env({ OUTBOUND_ALLOWLIST: '' })).outboundAllowlist).toEqual({ addresses: [], invalid: false });
    expect(layerOf(env({ OUTBOUND_ALLOWLIST: '  ' })).outboundAllowlist).toEqual({ addresses: [], invalid: false });
    expect(layerOf(env({ OUTBOUND_ALLOWLIST: 'A@example.com, b@example.org' })).outboundAllowlist).toEqual({ addresses: ['a@example.com', 'b@example.org'], invalid: false });
    expect(layerOf(env({ OUTBOUND_ALLOWLIST: 'a@example.com,,bad' })).outboundAllowlist).toEqual({ addresses: [], invalid: true });
    expect(layerOf(env({ OUTBOUND_ALLOWLIST: '' })).restricting).toEqual(['OUTBOUND_ALLOWLIST']);
  });

  it.each(Object.values(DAILY_CAP_SETTINGS).map((s) => s.variable))('%s: absent nothing, empty removable, valid the cap, invalid 0', (variable) => {
    const action = QUOTA_ACTIONS.find((a) => DAILY_CAP_SETTINGS[QUOTA_LIMIT_FIELDS[a]].variable === variable)!;
    expect(layerOf(env()).dailyCaps).toEqual({});
    const empty = layerOf(env({ [variable]: ' ' }));
    expect(empty.dailyCaps).toEqual({});
    expect(empty.removable).toEqual([variable]);
    const valid = layerOf(env({ [variable]: '5' }));
    expect(valid.dailyCaps).toEqual({ [action]: 5 });
    expect(valid.restricting).toEqual([variable]);
    for (const bad of ['x', '-1', '1.5', '999999', 3.5]) expect(layerOf(env({ [variable]: bad })).dailyCaps, String(bad)).toEqual({ [action]: 0 });
    expect(layerOf(env({ [variable]: 7 })).dailyCaps).toEqual({ [action]: 7 });
  });

  it.each(FAMILIES.filter((f) => !f.includes('.mail.read') || f === 'mail.read'))('%s switch: absent nothing, "true" removable, anything else turns the op off', (f) => {
    const variable = FLAG_VAR[f];
    const [, category, op] = FAMILY_OP[f];
    expect(layerOf(env()).opsOff).toEqual([]);
    const on = layerOf(env({ [variable]: 'true' }));
    expect(on.opsOff).toEqual([]);
    expect(on.removable).toEqual([variable]);
    for (const v of ['false', '', 'TRUE', 'yes', 1, true]) {
      const l = layerOf(env({ [variable]: v }));
      expect(l.opsOff, String(v)).toEqual([{ category, op }]);
      expect(l.restricting).toEqual([variable]);
    }
  });

  it.each([['CAP_M365_MAIL_READ', 'graph-mail'], ['CAP_GMAIL_MAIL_READ', 'gmail-mail']] as const)('%s: anything but "true" turns read off for every %s binding', (variable, connector) => {
    expect(layerOf(env({ [variable]: 'true' })).connectorReadOff).toEqual([]);
    for (const v of ['false', '', 'nope']) expect(layerOf(env({ [variable]: v })).connectorReadOff).toEqual([connector]);
  });

  it('MAILBOX_OVERRIDES: absent nothing, empty removable, valid the overrides, invalid none and marked', () => {
    expect(layerOf(env()).mailboxOverrides).toBeNull();
    const empty = layerOf(env({ MAILBOX_OVERRIDES: '' }));
    expect(empty.mailboxOverrides).toBeNull();
    expect(empty.removable).toEqual(['MAILBOX_OVERRIDES']);
    expect(layerOf(env({ MAILBOX_OVERRIDES: '{"sent":"Sent Items"}' })).mailboxOverrides).toEqual({ overrides: { sent: 'Sent Items' }, invalid: false, applied: false });
    expect(layerOf(env({ MAILBOX_OVERRIDES: '{"spam":"x"}' })).mailboxOverrides).toEqual({ overrides: {}, invalid: true, applied: false });
  });

  it('non-safety legacy variables are removable, never issues; global variables are neither', () => {
    const l = layerOf(env({ MAIL_ADDRESS: 'me@example.com', IMAP_USERNAME: '', DAV_USERNAME: 'x', IMAP_MAX_CONNECTIONS: '2', CALENDAR_WRITE_SHARED: '',
      M365_MAIL_ADDRESS: '', M365_TENANT_ID: '', M365_CLIENT_ID: '', GMAIL_ADDRESS: '', GMAIL_CLIENT_ID: '', OWNER_TIMEZONE: 'UTC', IP_ALLOWLIST_MODE: 'enforce' }));
    expect(l.restricting).toEqual([]);
    expect([...l.removable].sort()).toEqual(['CALENDAR_WRITE_SHARED', 'DAV_USERNAME', 'GMAIL_ADDRESS', 'GMAIL_CLIENT_ID', 'IMAP_MAX_CONNECTIONS',
      'IMAP_USERNAME', 'M365_CLIENT_ID', 'M365_MAIL_ADDRESS', 'M365_TENANT_ID', 'MAIL_ADDRESS']);
  });
});

describe('in the declared model', () => {
  const m = (e: Env, literal: unknown = PERMISSIVE): GatewayConfig => buildGatewayConfig(literal, e, parseConfig(e));

  it('each restricting variable is reported by name with legacy_env_restricting, in CONFIG_VARS order', () => {
    const r = m(env({ OUTBOUND_ALLOWLIST: '', CAP_MAIL_SEND: 'false', CAP_M365_MAIL_READ: 'false', LIMIT_DELETES_PER_DAY: '3',
      MAILBOX_OVERRIDES: '{"sent":"S"}', CAP_MAIL_READ: 'true' }));
    expect(r.issues).toEqual(['OUTBOUND_ALLOWLIST', 'CAP_MAIL_SEND', 'LIMIT_DELETES_PER_DAY', 'MAILBOX_OVERRIDES', 'CAP_M365_MAIL_READ']
      .map((variable) => ({ code: 'legacy_env_restricting', variable })));
    expect(r.legacy!.removable).toEqual(['CAP_MAIL_READ']);
  });

  it('"true" switches add nothing (no issue, no restriction)', () => {
    const allTrue = Object.fromEntries(Object.values(FLAG_VAR).map((v) => [v, 'true']));
    const r = m(env(allTrue));
    expect(r.issues).toEqual([]);
    expect(r.legacy).toMatchObject({ opsOff: [], connectorReadOff: [], restricting: [] });
    expect(r.legacy!.removable).toHaveLength(9);
  });

  it('the wrangler.jsonc linked switches ("false") keep linked mail off, and OUTBOUND_ALLOWLIST "" keeps mailing nobody', () => {
    const r = m(env({ OUTBOUND_ALLOWLIST: '', CAP_M365_MAIL_READ: 'false', CAP_GMAIL_MAIL_READ: 'false' }));
    const m365 = r.accounts.find((a) => a.id === 'm365')!.services.mail!;
    expect(opAfterLayer(m365, 'read', r.legacy!)).toBe(false);
    expect(allowlistAfterLayer(['x@example.com'], r.legacy!)).toEqual([]);
  });

  it('MAILBOX_OVERRIDES making a non-standard folder the Sent role reaches the icloud mail binding', () => {
    const r = m(env({ MAILBOX_OVERRIDES: '{"sent":"Outbox Archive"}' }));
    expect(r.accounts[0]!.services.mail!.settings.mailboxOverrides).toEqual({ sent: 'Outbox Archive' });
    expect(r.legacy!.mailboxOverrides).toEqual({ overrides: { sent: 'Outbox Archive' }, invalid: false, applied: true });
  });

  it('...unless that binding sets its own mailboxOverrides', () => {
    const own = structuredClone(PERMISSIVE) as typeof PERMISSIVE;
    (own.accounts[0]!.services.mail as Record<string, unknown>).settings = { mailboxOverrides: { sent: 'Mine' } };
    const r = m(env({ MAILBOX_OVERRIDES: '{"sent":"Outbox Archive"}' }), own);
    expect(r.accounts[0]!.services.mail!.settings.mailboxOverrides).toEqual({ sent: 'Mine' });
    expect(r.legacy!.mailboxOverrides!.applied).toBe(false);
  });

  it('an invalid MAILBOX_OVERRIDES applies no overrides; no icloud mail binding means no effect', () => {
    const inv = m(env({ MAILBOX_OVERRIDES: 'not json' }));
    expect(inv.accounts[0]!.services.mail!.settings.mailboxOverrides).toBeUndefined();
    expect(inv.legacy!.mailboxOverrides).toEqual({ overrides: {}, invalid: true, applied: false });
    const noMail = structuredClone(PERMISSIVE) as typeof PERMISSIVE;
    delete (noMail.accounts[0]!.services as Record<string, unknown>).mail;
    const r = m(env({ MAILBOX_OVERRIDES: '{"sent":"X"}' }), noMail);
    expect(r.accounts[0]!.services.mail).toBeUndefined();
    expect(r.legacy!.mailboxOverrides!.applied).toBe(false);
    for (const a of r.accounts) for (const b of Object.values(a.services)) expect(b!.settings.mailboxOverrides).toBeUndefined();
  });

  it('a generic imap binding on the icloud account receives the overrides too', () => {
    const imap = structuredClone(PERMISSIVE) as typeof PERMISSIVE;
    (imap.accounts[0]!.services as Record<string, unknown>).mail = { connector: 'imap', settings: { imapHost: 'imap.mail.me.com', smtpHost: 'smtp.mail.me.com' } };
    const r = m(env({ MAILBOX_OVERRIDES: '{"drafts":"Brouillons"}' }), imap);
    expect(r.accounts[0]!.services.mail!.settings.mailboxOverrides).toEqual({ drafts: 'Brouillons' });
  });

  it('synthesis mode has no legacy layer (synthesis already reads the variables)', () => {
    expect(m(env({ CAP_MAIL_SEND: 'false', MAIL_ADDRESS: 'me@example.com' }), { version: 1, tags: {}, accounts: [] }).legacy).toBeNull();
  });
});

describe('PROPERTY: declaring accounts can never loosen a legacy setting (2,000 seeded random environments)', () => {
  it('the declared policy combined with the layer is never wider than what the legacy variables alone allow', () => {
    const DECLARED_CAPS: Partial<Record<QuotaAction, number>> = { send: 500, deletes: 100 };
    const literal = { ...PERMISSIVE, accounts: PERMISSIVE.accounts.map((a) => ({ ...a, policy: { dailyCaps: DECLARED_CAPS } })) };
    let restricted = 0;
    let overridden = 0;
    for (const raw of randomEnvs(2000, 0x1e9ac7)) {
      const e = { ...WORKED_EXAMPLE_SECRETS, M365_CLIENT_SECRET: 's', GMAIL_CLIENT_SECRET: 's', ...(raw as unknown as Record<string, unknown>) } as unknown as Env;
      const cfg = parseConfig(e);
      const r = buildGatewayConfig(literal, e, cfg);
      expect(r.mode).toBe('declared');
      const layer = r.legacy!;
      const ev = e as unknown as Record<string, unknown>;
      // Switches: a present switch that is not "true" (so today's flag is off) keeps that op off for every binding.
      for (const f of FAMILIES) {
        const variable = FLAG_VAR[f];
        if (ev[variable] === undefined || cfg.flags[f]) continue;   // only an undefined variable is absent (null restricts, as today)
        const [id, category, op] = FAMILY_OP[f];
        const b = r.accounts.find((a) => a.id === id)?.services[category];
        if (b !== undefined) expect(opAfterLayer(b, op, layer), `${f} ${String(ev[variable])}`).toBe(false);
        // ...and every other binding of that category for the iCloud families.
        if (!f.includes('.mail.read') || f === 'mail.read') {
          for (const a of r.accounts) { const x = a.services[category]; if (x !== undefined) expect(opAfterLayer(x, op, layer)).toBe(false); }
        }
        restricted++;
      }
      // The allowlist: when OUTBOUND_ALLOWLIST is set, the result is within today's list (empty when today's is invalid).
      if (typeof ev.OUTBOUND_ALLOWLIST === 'string') {
        const today = cfg.problems.includes('allowlist_invalid') ? [] : [...cfg.allowlist];
        for (const declared of [null, ['owner@icloud.com', 'zz@example.com'], []]) {
          const got = allowlistAfterLayer(declared, layer)!;
          for (const x of got) expect(today).toContain(x);
        }
      }
      // Caps: a present LIMIT_*_PER_DAY bounds the result by today's cap (invalid = 0).
      for (const a of QUOTA_ACTIONS) {
        const today = cfg.limits[QUOTA_LIMIT_FIELDS[a]];
        if (today === null) continue;
        expect(capAfterLayer(DECLARED_CAPS[a], layer, a)!, a).toBeLessThanOrEqual(today);
      }
      // Folder roles: a valid present MAILBOX_OVERRIDES reaches the icloud mail binding exactly (when it exists).
      const icloudMail = r.accounts.find((a) => a.id === 'icloud')?.services.mail;
      if (layer.mailboxOverrides !== null && !layer.mailboxOverrides.invalid && icloudMail !== undefined) {
        expect(icloudMail.settings.mailboxOverrides).toEqual(cfg.mailboxOverrides);
        expect(layer.mailboxOverrides.applied).toBe(true);
        overridden++;
      }
    }
    expect(restricted).toBeGreaterThan(500);
    expect(overridden).toBeGreaterThan(20);
  });
});

describe('a capability switch that is null or any defined non-"true" value counts as present and restricting (review fix)', () => {
  const NOT_TRUE: readonly unknown[] = [null, 0, 1, true, false, {}, [], 'TRUE', ' true', 'true ', ''];

  it.each(Object.values(FLAG_VAR).filter((v) => !v.startsWith('CAP_M365') && !v.startsWith('CAP_GMAIL')))('%s: undefined is absent; every other value but "true" turns the op off and is reported', (variable) => {
    expect(layerOf(env({ [variable]: undefined })).opsOff).toEqual([]);
    expect(layerOf(env({ [variable]: undefined })).restricting).toEqual([]);
    for (const v of NOT_TRUE) {
      const l = layerOf(env({ [variable]: v }));
      expect(l.opsOff, JSON.stringify(v)).toHaveLength(1);
      expect(l.restricting, JSON.stringify(v)).toEqual([variable]);
      const r = buildGatewayConfig(PERMISSIVE, env({ [variable]: v }), parseConfig(env({ [variable]: v })));
      expect(r.issues, JSON.stringify(v)).toEqual([{ code: 'legacy_env_restricting', variable }]);
    }
  });

  it.each([['CAP_M365_MAIL_READ', 'graph-mail'], ['CAP_GMAIL_MAIL_READ', 'gmail-mail']] as const)('%s: null and other non-"true" values turn read off for every %s binding', (variable, connector) => {
    expect(layerOf(env({ [variable]: undefined })).connectorReadOff).toEqual([]);
    for (const v of NOT_TRUE) {
      const l = layerOf(env({ [variable]: v }));
      expect(l.connectorReadOff, JSON.stringify(v)).toEqual([connector]);
      expect(l.restricting).toEqual([variable]);
    }
  });

  it('the other legacy variables: null / non-string values are never looser than today\'s parser reads them', () => {
    for (const variable of Object.values(DAILY_CAP_SETTINGS).map((s) => s.variable)) {
      const field = Object.values(QUOTA_LIMIT_FIELDS).find((x) => DAILY_CAP_SETTINGS[x].variable === variable)!;
      const action = QUOTA_ACTIONS.find((a) => QUOTA_LIMIT_FIELDS[a] === field)!;
      // null is "no cap" today (as undefined), so it adds no cap; any other defined non-string is invalid (0) today and in the layer.
      expect(layerOf(env({ [variable]: null })).dailyCaps).toEqual({});
      for (const v of [true, false, {}, [], 1.5, -1]) {
        const e = env({ [variable]: v });
        expect(parseConfig(e).limits[field], JSON.stringify(v)).toBe(0);
        expect(layerOf(e).dailyCaps, JSON.stringify(v)).toEqual({ [action]: 0 });
      }
      expect(layerOf(env({ [variable]: 0 })).dailyCaps).toEqual({ [action]: 0 });
    }
    // OUTBOUND_ALLOWLIST and MAILBOX_OVERRIDES: a non-string is absent to today's parser, so it adds nothing here either.
    for (const v of [null, 5, true, {}, []]) {
      const l = layerOf(env({ OUTBOUND_ALLOWLIST: v, MAILBOX_OVERRIDES: v }));
      expect(l.outboundAllowlist, JSON.stringify(v)).toBeNull();
      expect(l.mailboxOverrides, JSON.stringify(v)).toBeNull();
      expect(l.restricting).toEqual([]);
    }
  });

  it('PROPERTY: for a fully permissive declared config, the layer is never looser than today\'s parser (null and non-string values in the pools)', () => {
    const POOL: readonly unknown[] = [null, 0, 1, true, false, {}, [], 'true', 'false', '', 'TRUE', ' true', 'true ', '5', 'x'];
    const rng = (() => { let a = 0x51ed; return () => { a = (a + 0x6d2b79f5) >>> 0; let t = Math.imul(a ^ (a >>> 15), a | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296; }; })();
    const vars = [...Object.values(FLAG_VAR), ...Object.values(DAILY_CAP_SETTINGS).map((s) => s.variable)];
    let nulls = 0;
    let restricted = 0;
    for (const base of randomEnvs(1500, 0x7a11)) {
      const over: Record<string, unknown> = {};
      for (const v of vars) if (rng() < 0.4) over[v] = POOL[Math.floor(rng() * POOL.length)];
      const e = { ...WORKED_EXAMPLE_SECRETS, M365_CLIENT_SECRET: 's', GMAIL_CLIENT_SECRET: 's', ...(base as unknown as Record<string, unknown>), ...over } as unknown as Env;
      const cfg = parseConfig(e);
      const r = buildGatewayConfig(PERMISSIVE, e, cfg);
      expect(r.mode).toBe('declared');
      const layer = r.legacy!;
      for (const f of FAMILIES) {
        if (cfg.flags[f]) continue;                       // today: on, nothing to compare
        const [id, category, op] = FAMILY_OP[f];
        const b = r.accounts.find((a) => a.id === id)?.services[category];
        const pairs: GatewayBinding[] = (f.includes('.mail.read') && f !== 'mail.read')
          ? (b === undefined ? [] : [b])
          : r.accounts.flatMap((a) => (a.services[category] === undefined ? [] : [a.services[category]!]));
        // A switch that is not "true" today reads as off; the effective result must be off. Absent (undefined) adds nothing,
        // by design (§7.6): only a DEFINED variable is compared.
        if ((e as unknown as Record<string, unknown>)[FLAG_VAR[f]] === undefined) continue;
        for (const x of pairs) expect(opAfterLayer(x, op, layer), `${f} ${JSON.stringify((e as unknown as Record<string, unknown>)[FLAG_VAR[f]])}`).toBe(false);
        if ((e as unknown as Record<string, unknown>)[FLAG_VAR[f]] === null) nulls++;
        restricted++;
      }
      for (const a of QUOTA_ACTIONS) {
        const today = cfg.limits[QUOTA_LIMIT_FIELDS[a]];
        if (today === null) continue;
        const got = capAfterLayer(undefined, layer, a);
        expect(got, a).toBeDefined();
        expect(got!, a).toBeLessThanOrEqual(today);
      }
    }
    expect(nulls).toBeGreaterThan(50);
    expect(restricted).toBeGreaterThan(1000);
  });
});
