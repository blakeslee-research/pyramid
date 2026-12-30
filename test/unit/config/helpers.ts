// Shared fixtures for the typed-config tests (GATEWAY-DESIGN §7, §17.3): the shipped wrangler vars, the standard test
// vars, the design's worked example, and a small seeded generator of random environments (no dependencies).
import { CONFIG_VARS } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { secretRefOf, type AccountSwitches, type PanelAccount, type PanelApp, type PanelDoc, type PanelPolicy,
  type SettingsSnapshot } from '../../../src/settings/doc';
import { parseStoredDoc } from '../../../src/settings/validate';
import { fakeRateLimit, TEST_PASSWORD, TEST_VARS } from '../../fakes/test-deps';

declare global {
  interface ImportMeta {
    glob(pattern: string, options: { query: '?raw'; import: 'default'; eager: true }): Record<string, string>;
  }
}

const RAW = import.meta.glob('/wrangler.jsonc', { query: '?raw', import: 'default', eager: true });

/** Strips // and /* *\/ comments outside JSON strings (JSONC), then parses. */
export function parseJsonc(src: string): unknown {
  let out = '';
  let i = 0;
  while (i < src.length) {
    const c = src[i]!;
    if (c === '"') {
      let j = i + 1;
      while (j < src.length && src[j] !== '"') j += src[j] === '\\' ? 2 : 1;
      out += src.slice(i, j + 1);
      i = j + 1;
    } else if (c === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n') i++;
    } else if (c === '/' && src[i + 1] === '*') {
      const j = src.indexOf('*/', i + 2);
      i = j < 0 ? src.length : j + 2;
    } else {
      out += c;
      i++;
    }
  }
  return JSON.parse(out);
}

export const WRANGLER = parseJsonc(RAW['/wrangler.jsonc']!) as { vars?: Record<string, unknown> } & Record<string, unknown>;
export const SHIPPED_VARS: Readonly<Record<string, unknown>> = Object.freeze({ ...(WRANGLER.vars ?? {}) });

/** Stand-ins for the Worker's bindings (only their presence matters to the config parsers). */
export function stubBindings(): Record<string, unknown> {
  return { OAUTH_KV: {}, STATE: {}, RL_MCP: fakeRateLimit(), RL_AUTH: fakeRateLimit() };
}

/** The shipped wrangler vars with stubbed bindings and the Apple app password (the live worker's environment). */
export function shippedEnv(over: Record<string, unknown> = {}): Env {
  return { ...stubBindings(), ...SHIPPED_VARS, APPLE_APP_PASSWORD: TEST_PASSWORD, ...over } as unknown as Env;
}

/** The test suite's standard vars (vitest.config.ts) with stubbed bindings. */
export function standardEnv(over: Record<string, unknown> = {}): Env {
  return { ...stubBindings(), ...TEST_VARS, ...over } as unknown as Env;
}

export const STRONG_KEY = 'Kx7q-Rm2p-W9vz-Ld4n-Hb8s-Tj3y-Fc6g-Qe5w';
/**
 * The Microsoft 365 and Gmail deployment variables of before Run 2 S2. Since S2 they configure NOTHING (the accounts come
 * from the panel's stored settings); kept so tests can show that a deployment still carrying them gets no linked account.
 * INTEGRATOR: tests outside test/unit/config that spread these to obtain linked accounts must declare them through stored
 * settings instead (panelDoc and panelSnapshot below).
 */
export const M365_VARS = Object.freeze({
  CAP_M365_MAIL_READ: 'true', M365_MAIL_ADDRESS: 'me@corp.example', M365_TENANT_ID: '00000000-0000-0000-0000-000000000000',
  M365_CLIENT_ID: '11111111-1111-1111-1111-111111111111',
});
export const GMAIL_VARS = Object.freeze({
  CAP_GMAIL_MAIL_READ: 'true', GMAIL_ADDRESS: 'me@gmail.example', GMAIL_CLIENT_ID: '1234567890-abc.apps.googleusercontent.com',
});
export const FORMER_LINKED_VARS = Object.freeze({ ...M365_VARS, ...GMAIL_VARS });

// ---------------------------------------------------------------------------------------------
// Panel settings documents (Run 2, S2)

/** sha256('11111111-1111-1111-1111-111111111111') and sha256('1234567890-abc.apps.googleusercontent.com'), first 12 hex, are
 *  computed by secretRefOf at test time; these apps carry refs built with it (panelApps). */
export const MS_CLIENT_ID = '11111111-1111-1111-1111-111111111111';
export const GOOGLE_CLIENT_ID = '1234567890-abc.apps.googleusercontent.com';

/** The two example apps, with their secret refs. */
export async function panelApps(): Promise<Record<string, PanelApp>> {
  return {
    ms: { provider: 'microsoft', label: 'Microsoft', clientId: MS_CLIENT_ID, authority: 'common',
      secretRef: await secretRefOf({ id: 'ms', clientId: MS_CLIENT_ID }) },
    google: { provider: 'google', label: 'Google', clientId: GOOGLE_CLIENT_ID, authority: 'google',
      secretRef: await secretRefOf({ id: 'google', clientId: GOOGLE_CLIENT_ID }) },
  };
}

/** A panel account with everything on (the owner's default), overridable. */
export function panelAccount(id: string, app: string, over: Partial<PanelAccount> = {}): PanelAccount {
  return { id, label: id.toUpperCase(), app, enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false, ...over };
}

/** A document with the given sections (each with minReader 1 unless given as a full section). */
export function panelDoc(s: { apps?: Record<string, PanelApp>; accounts?: PanelAccount[]; icloud?: AccountSwitches; policy?: PanelPolicy;
  extra?: Record<string, unknown> } = {}): PanelDoc {
  const sections: Record<string, unknown> = { ...(s.extra ?? {}) };
  if (s.apps !== undefined) sections.apps = { minReader: 1, items: s.apps };
  if (s.accounts !== undefined) sections.accounts = { minReader: 1, items: s.accounts };
  if (s.icloud !== undefined) sections.icloud = { minReader: 1, items: s.icloud };
  if (s.policy !== undefined) sections.policy = { minReader: 1, items: s.policy };
  return { v: 1, sections } as PanelDoc;
}

/** The snapshot loadSettings would give for `doc` stored at `rev` (validated exactly as the store does). */
export function panelSnapshot(doc: PanelDoc | null, rev = 1): SettingsSnapshot {
  const v = doc === null ? parseStoredDoc('') : parseStoredDoc(JSON.stringify(doc));
  return { rev: doc === null ? 0 : rev, doc: v.doc, problems: v.problems, source: 'store', view: v.view, at: 1_000 };
}

/** The worked example of GATEWAY-DESIGN §7.2, verbatim (C§16: it parses with zero issues when its secrets are set). */
export const WORKED_EXAMPLE = {
  version: 1,
  global: { policy: {
    outboundAllowlist: ['me@example.com', 'partner@example.net', 'boss@corp.example', 'team@corp.example'],
  } },
  tags: {
    personal: {},
    family: { description: 'shared with the family calendar assistant' },
    work: { policy: { outboundAllowlist: ['boss@corp.example', 'team@corp.example'], dailyCaps: { send: 20 } } },
    school: { policy: { readOnly: true } },
    finance: { policy: { draftOnly: true } },
  },
  oauthApps: {
    corp: { provider: 'microsoft', tenant: '00000000-0000-0000-0000-000000000000',
            clientId: '11111111-1111-1111-1111-111111111111', clientSecret: 'M365_CLIENT_SECRET' },
    google: { provider: 'google', clientId: '1234567890-abc.apps.googleusercontent.com', clientSecret: 'GMAIL_CLIENT_SECRET' },
  },
  accounts: [
    { id: 'icloud', label: 'Personal iCloud', tags: ['personal'], address: 'me@example.com',
      auth: { kind: 'password', username: 'me@example.com', secret: 'APPLE_APP_PASSWORD' },
      services: {
        mail: { connector: 'icloud-mail', ops: { read: true, write: true, send: true } },
        calendar: { connector: 'icloud-calendar', ops: { read: true, write: true }, tags: ['personal', 'family'] },
        contacts: { connector: 'icloud-contacts', ops: { read: true, write: true } },
      } },
    { id: 'm365', label: 'Work (Microsoft 365)', tags: ['work'], address: 'me@corp.example',
      auth: { kind: 'oauth2', app: 'corp' },
      services: {
        mail: { connector: 'graph-mail', ops: { read: true, write: true, send: true } },
        calendar: { connector: 'graph-calendar', ops: { read: true, write: true } },
      } },
    { id: 'gmail', label: 'Personal Gmail', tags: ['personal'], address: 'me@gmail.example',
      auth: { kind: 'oauth2', app: 'google' },
      services: {
        mail: { connector: 'gmail-mail', ops: { read: true } },
        calendar: { connector: 'google-calendar', ops: { read: true, write: true } },
      } },
    { id: 'school', label: 'School Gmail', tags: ['school'], address: 'me@school.example',
      auth: { kind: 'oauth2', app: 'google' },
      services: { mail: { connector: 'gmail-mail', ops: { read: true } } } },
    { id: 'fastmail', label: 'Fastmail', tags: ['personal', 'finance'], address: 'me@fastmail.example',
      auth: { kind: 'password', username: 'me@fastmail.example', secret: 'FASTMAIL_MAIL_PASSWORD' },
      services: {
        mail: { connector: 'imap', ops: { read: true, write: true, send: true },
          settings: { imapHost: 'imap.fastmail.com', smtpHost: 'smtp.fastmail.com', smtpPort: 465 } },
        calendar: { connector: 'caldav', ops: { read: true }, auth: { secret: 'FASTMAIL_DAV_PASSWORD' },
          settings: { root: 'https://caldav.fastmail.com/' } },
        contacts: { connector: 'carddav', ops: { read: true }, auth: { secret: 'FASTMAIL_DAV_PASSWORD' },
          settings: { root: 'https://carddav.fastmail.com/' } },
      } },
  ],
} as const;

export const WORKED_EXAMPLE_SECRETS = Object.freeze({
  APPLE_APP_PASSWORD: TEST_PASSWORD, M365_CLIENT_SECRET: 'm365-secret-value', GMAIL_CLIENT_SECRET: 'gmail-secret-value',
  FASTMAIL_MAIL_PASSWORD: 'fm-mail-secret', FASTMAIL_DAV_PASSWORD: 'fm-dav-secret',
});

/** A deep copy of a JSON-like value (to mutate fixtures safely). */
export function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

// ---------------------------------------------------------------------------------------------
// Seeded random environments

/** mulberry32: a tiny deterministic PRNG returning floats in [0, 1). */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
}

const pick = <T>(rng: () => number, xs: readonly T[]): T => xs[Math.floor(rng() * xs.length)]!;

/** Per-variable pools of valid and invalid values (each draw also may be absent, empty, whitespace or non-string). */
const VALID: Readonly<Record<string, readonly string[]>> = {
  PUBLIC_HOSTNAME: ['bridge.test', 'mcp.example.com'],
  MAIL_ADDRESS: ['owner@icloud.com', 'me@example.com', 'x.y@me.com'],
  IMAP_USERNAME: ['owner', 'other@example.com', 'owner@icloud.com'],
  DAV_USERNAME: ['owner@example.com', 'dav@icloud.com', 'owner@icloud.com'],
  OWNER_TIMEZONE: ['Europe/Paris', 'UTC', 'America/Los_Angeles'],
  OUTBOUND_ALLOWLIST: ['a@example.com,b@example.org', 'owner@icloud.com', ' friend@example.org '],
  CALENDAR_WRITE_SHARED: ['k1.L2NhbC9hLw', 'k1.L2NhbC9hLw,k1.L2NhbC9iLw', ' k1.AAAA , '],
  OAUTH_CLIENT_MODE: ['own', 'cimd'],
  OAUTH_EXTRA_REDIRECT_URI: ['https://claude.ai/api/mcp/other_callback'],
  IP_ALLOWLIST_MODE: ['enforce', 'off'],
  IP_ALLOWLIST_EXTRA: ['10.0.0.0/8', '2001:db8::/32,192.0.2.0/24'],
  IMAP_MAX_CONNECTIONS: ['1', '2', '3', '9', '-4'],
  MAILBOX_OVERRIDES: ['{"sent":"Sent Items"}', '{"archive":"Archive 2026","trash":"Bin"}', '{}'],
  BRIDGE_DISABLED: ['false', 'FALSE', 'true'],
  PANEL_SETTINGS: ['on', 'off', 'OFF ', ''],
};
const INVALID: Readonly<Record<string, readonly string[]>> = {
  PUBLIC_HOSTNAME: ['Bad Host', '127.0.0.1', 'localhost'],
  MAIL_ADDRESS: ['not-an-address', 'a@b'],
  IMAP_USERNAME: ['a b', 'x@'],
  DAV_USERNAME: ['nope'],
  OWNER_TIMEZONE: ['Mars/Base', '../etc'],
  OUTBOUND_ALLOWLIST: ['x,,y', 'a@example.com,bad'],
  CALENDAR_WRITE_SHARED: ['k2.icloud.AAAA', 'k1.A A'],
  OAUTH_CLIENT_MODE: ['CIMD', 'other'],
  OAUTH_EXTRA_REDIRECT_URI: ['http://evil.example/cb', 'https://claude.ai/x?y=1'],
  IP_ALLOWLIST_MODE: ['OFF', 'disabled'],
  IP_ALLOWLIST_EXTRA: ['x', '10.0.0.0'],
  IMAP_MAX_CONNECTIONS: ['x', '1.5'],
  MAILBOX_OVERRIDES: ['notjson', '{"x":"y"}', '{"sent":""}', '[]'],
  BRIDGE_DISABLED: ['maybe', '1'],
  PANEL_SETTINGS: ['of', 'disabled', '0'],
};
const CAP_VALID = ['true', 'true', 'false'];
const CAP_INVALID = ['TRUE', '1', 'yes', 'True ', ' true', 'true ', 'TRUE'];
const LIMIT_VALID = ['0', '1', '20', ' 7 ', '100'];
const LIMIT_INVALID = ['-1', '1.5', 'abc', '+3', '999999', '5001'];
const NON_STRINGS: readonly unknown[] = [5, true, {}, null, 0];

function poolsFor(name: string): { valid: readonly unknown[]; invalid: readonly unknown[] } {
  if (name.startsWith('CAP_')) return { valid: CAP_VALID, invalid: CAP_INVALID };
  if (name.startsWith('LIMIT_')) return { valid: LIMIT_VALID, invalid: [...LIMIT_INVALID, 7, 0] };
  return { valid: VALID[name] ?? ['x'], invalid: INVALID[name] ?? ['?'] };
}

/** One draw for a variable: absent 20%, empty 7%, whitespace 4%, non-string 4%, invalid 15%, valid otherwise. */
function draw(rng: () => number, name: string): unknown {
  const r = rng();
  const p = poolsFor(name);
  if (r < 0.2) return undefined;
  if (r < 0.27) return '';
  if (r < 0.31) return '  ';
  if (r < 0.35) return pick(rng, NON_STRINGS);
  if (r < 0.5) return pick(rng, p.invalid);
  return pick(rng, p.valid);
}

const SECRET_POOLS: Readonly<Record<string, readonly unknown[]>> = {
  APPLE_APP_PASSWORD: [TEST_PASSWORD, TEST_PASSWORD, 'x'],
  SETUP_TOKEN: [STRONG_KEY, 'short'],
  LINKED_TOKEN_KEY: [STRONG_KEY, STRONG_KEY, 'weak-key'],
};

/** A random environment: every CONFIG_VARS entry and each secret drawn from its pools, bindings sometimes missing. */
export function randomEnv(rng: () => number): Env {
  const e: Record<string, unknown> = { OAUTH_KV: {}, STATE: {} };
  if (rng() < 0.9) e.RL_MCP = fakeRateLimit();
  if (rng() < 0.9) e.RL_AUTH = fakeRateLimit();
  for (const name of CONFIG_VARS) {
    const v = draw(rng, name);
    if (v !== undefined) e[name] = v;
  }
  for (const [name, pool] of Object.entries(SECRET_POOLS)) {
    const r = rng();
    if (r < 0.25) continue;
    e[name] = r < 0.3 ? '' : r < 0.33 ? pick(rng, NON_STRINGS) : pick(rng, pool);
  }
  return e as unknown as Env;
}

/** `n` seeded random environments (the same list on every run). */
export function randomEnvs(n: number, seed = 0x5eed_c0f1): Env[] {
  const rng = mulberry32(seed);
  return Array.from({ length: n }, () => randomEnv(rng));
}
