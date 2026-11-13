// The typed config loader (GATEWAY-DESIGN §7.3-§7.6, GATEWAY-CONTRACTS C§16; SEC-94, SEC-102). Builds the gateway
// model ALONGSIDE today's `Config`: it calls getConfig(env) and never changes what that returns.
//  - Synthesis mode (the file declares no accounts and `legacyEnv` is not 'off'): the accounts are built from the
//    parsed `Config`, so they say exactly what today's env vars say (§7.5).
//  - Declared mode: the file's literal is validated item by item and the legacy safety variables still present in
//    the environment become a restrictive layer (§7.6).
// It never throws: an internal failure yields a model with no accounts and one `config_invalid` issue. An issue
// carries only a code, a valid account id, a category, a declared tag or an environment variable NAME, never a value.
// Only this module imports pyramid.config.ts (source-scan rule). Consumed from the policy phase (P2); in P1 only
// app.ts calls it, as a dark launch whose result is unused.
import { normalizeAddress } from '../core/address';
import { CONFIG_VARS, DAILY_CAP_SETTINGS, getConfig, isValidGoogleClientId, isValidM365ClientId, isValidM365Tenant,
  parseHostname, type Config } from '../core/config';
import type { Env } from '../core/env';
import { secretPresent } from '../core/secrets';
import { connectorSpec, OP_CLASSES, type CategoryId, type ConnectorId, type ConnectorSpec,
  type OpClass } from './connectors';
import shippedConfig from './pyramid.config';
import {
  AccountIdZ, AccountSpecZ, AuthZ, BindingAuthZ, BindingZ, CategoryIdZ, FANOUT_DEFAULT, FANOUT_MAX, FANOUT_MIN, MAX_TAGS,
  OAuthAppZ, PolicyAllowlistZ, PolicyCapZ, PolicyFlagZ, PyramidConfigZ, QUOTA_ACTIONS, QUOTA_LIMIT_FIELDS, QUOTA_MAX_DAILY,
  SecretNameZ, TagZ,
  type ConfigIssue, type ConfigIssueCode, type GatewayAccount, type GatewayAuth, type GatewayBinding, type GatewayConfig,
  type GatewayOAuthApp, type GatewayPolicy, type LegacyLayer, type QuotaAction, type Tag,
} from './schema';

// ---------------------------------------------------------------------------------------------
// Test seam: a no-op unless `import.meta.env.MODE === 'test'` (set by Vite/Vitest; undefined in the wrangler bundle).

function isTestMode(): boolean {
  return (import.meta as { env?: { MODE?: string } }).env?.MODE === 'test';
}

let gatewayOverride: { readonly literal: unknown; readonly failWith: Error | null } | null = null;
let overrideGeneration = 0;

/**
 * Replaces the shipped config literal with `cfg` (any value, valid or not); `null` restores the shipped file. With
 * `failWith`, getGatewayConfig throws that error instead (to exercise the caller's guard). Test mode only.
 */
export function __setGatewayConfigForTest(cfg: unknown | null, failWith?: Error): void {
  if (!isTestMode()) return;
  gatewayOverride = cfg === null && failWith === undefined ? null : { literal: cfg === null ? shippedConfig : cfg, failWith: failWith ?? null };
  overrideGeneration++;
}

// ---------------------------------------------------------------------------------------------
// Secret names (GATEWAY-DESIGN §7.4)

/** Binding names of the Worker (wrangler.jsonc) plus the provider helper the OAuth library injects. */
export const RESERVED_BINDING_NAMES = Object.freeze(['OAUTH_KV', 'STATE', 'RL_MCP', 'RL_AUTH', 'OAUTH_PROVIDER'] as const);
/** Global secrets that no account may use. */
export const RESERVED_SECRET_NAMES = Object.freeze(['SETUP_TOKEN', 'LINKED_TOKEN_KEY'] as const);
const RESERVED_NAMES: ReadonlySet<string> = new Set<string>([...RESERVED_BINDING_NAMES, ...CONFIG_VARS, ...RESERVED_SECRET_NAMES]);

function isSecretSet(env: Env, name: string): boolean {
  return secretPresent(env, name);
}

/**
 * The secret-name rule (SEC-94): the name matches /^[A-Z][A-Z0-9_]{2,63}$/, is not a binding name, a var name or a
 * reserved secret (plus `extraReserved`, e.g. the bindings and vars of wrangler.jsonc), and names a non-empty string in
 * `env`. Returns the issue code, or null when the name passes. Reads presence only; the value never leaves.
 */
export function checkSecretName(name: unknown, env: Env, extraReserved: Iterable<string> = []):
  'secret_name_invalid' | 'secret_reserved' | 'secret_missing' | null {
  if (typeof name !== 'string' || !SecretNameZ.safeParse(name).success) return 'secret_name_invalid';
  if (RESERVED_NAMES.has(name)) return 'secret_reserved';
  for (const r of extraReserved) if (r === name) return 'secret_reserved';
  return isSecretSet(env, name) ? null : 'secret_missing';
}

// ---------------------------------------------------------------------------------------------
// Owner-configured hosts (GATEWAY-DESIGN §12.3)

const FORBIDDEN_HOST_SUFFIXES = ['localhost', 'local', 'internal', 'arpa', 'workers.dev'] as const;

/** A last label the URL parser reads as an IPv4 number: decimal, octal, or 0x-prefixed hex (even a bare `0x`). */
const NUMERIC_LAST_LABEL_RE = /^(\d+|0x[0-9a-f]*)$/i;

/**
 * The owner-host rule for a bare host: a DNS name passing HOSTNAME_RE (lowercase, so no userinfo, port or IPv6
 * bracket), whose last label is not a number in any form the URL parser accepts for IPv4 (`127.1`, `0x7f.0x1`,
 * `127.0.0.0x1`) and which the URL parser leaves unchanged; not the gateway's own public hostname or a name under it,
 * and not localhost, *.local, *.internal, *.arpa or *.workers.dev. `publicHostname` is the parsed PUBLIC_HOSTNAME ('' when
 * invalid). Returns the issue code or null.
 */
export function checkOwnerHost(host: unknown, publicHostname: string): 'host_invalid' | 'host_forbidden' | null {
  if (typeof host !== 'string') return 'host_invalid';
  const lower = host.toLowerCase();
  if (FORBIDDEN_HOST_SUFFIXES.some((s) => lower === s || lower.endsWith(`.${s}`))) return 'host_forbidden';
  if (publicHostname !== '' && (lower === publicHostname || lower.endsWith(`.${publicHostname}`))) return 'host_forbidden';
  if (parseHostname(host) === null) return 'host_invalid';
  // parseHostname (today's rule) only rejects an all-decimal last label; the URL parser also reads octal and hex
  // numbers as IPv4, so an IP literal must be refused here (owner-configured hosts are DNS names only).
  if (NUMERIC_LAST_LABEL_RE.test(host.slice(host.lastIndexOf('.') + 1))) return 'host_invalid';
  try {
    // Belt and braces: anything the URL parser rewrites is not a plain DNS name.
    if (new URL(`https://${host}/`).hostname !== host) return 'host_invalid';
  } catch {
    return 'host_invalid';
  }
  return null;
}

/** Printable ASCII only (U+0021-U+007E): no control character, space, DEL or non-ASCII character anywhere in an owner URL. */
const OWNER_URL_CHARS_RE = /^[\x21-\x7e]*$/;

/**
 * The owner-host rule for an `https://host/path` URL: printable ASCII only (anywhere, the path included), no userinfo,
 * port, query or fragment; the host as above.
 */
export function checkOwnerUrl(url: unknown, publicHostname: string): 'host_invalid' | 'host_forbidden' | null {
  if (typeof url !== 'string' || !OWNER_URL_CHARS_RE.test(url)) return 'host_invalid';
  const m = /^https:\/\/([^/?#\s]*)(?:\/[^?#\s]*)?$/.exec(url);
  return m === null ? 'host_invalid' : checkOwnerHost(m[1], publicHostname);
}

function checkSettingsHosts(spec: ConnectorSpec, settings: Readonly<Record<string, unknown>>, publicHostname: string):
  'host_invalid' | 'host_forbidden' | null {
  const hs = spec.hostSettings;
  if (hs === undefined) return null;
  for (const k of hs.hosts ?? []) {
    const c = checkOwnerHost(settings[k], publicHostname);
    if (c !== null) return c;
  }
  if (hs.url !== undefined) {
    const c = checkOwnerUrl(settings[hs.url], publicHostname);
    if (c !== null) return c;
  }
  if (hs.hostList !== undefined && settings[hs.hostList] !== undefined) {
    const list = settings[hs.hostList];
    if (!Array.isArray(list)) return 'host_invalid';
    for (const h of list) {
      const c = checkOwnerHost(h, publicHostname);
      if (c !== null) return c;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------------------------
// Issues

type IssueFields = Omit<ConfigIssue, 'code'>;

class Issues {
  readonly list: ConfigIssue[] = [];
  readonly #seen = new Set<string>();

  add(code: ConfigIssueCode, f: IssueFields = {}): void {
    const issue: { -readonly [K in keyof ConfigIssue]: ConfigIssue[K] } = { code };
    if (f.account !== undefined) issue.account = f.account;
    if (f.category !== undefined) issue.category = f.category;
    if (f.tag !== undefined) issue.tag = f.tag;
    if (f.variable !== undefined) issue.variable = f.variable;
    const key = JSON.stringify(issue);
    if (this.#seen.has(key)) return;
    this.#seen.add(key);
    this.list.push(issue);
  }
}

// ---------------------------------------------------------------------------------------------
// Policies (fail closed key by key, GATEWAY-DESIGN §7.3)

const EMPTY_POLICY: GatewayPolicy = { readOnly: false, draftOnly: false, outboundAllowlist: null, outboundAllowlistInvalid: false, dailyCaps: {} };
const QUOTA_ACTION_SET: ReadonlySet<string> = new Set<string>(QUOTA_ACTIONS);

/** A JSON-like object: prototype Object.prototype or null (not an array, Map, class instance or custom prototype). */
function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

/**
 * One policy level. Absent → no restriction. Each key fails closed on its own: a bad or over-maximum cap becomes 0; a
 * bad allowlist becomes empty and is marked invalid; a bad flag, an unknown key (also inside `dailyCaps`) or a value
 * that is not an object forces read-only. Any of these calls `onInvalid` once.
 */
export function parsePolicy(raw: unknown, onInvalid: () => void): GatewayPolicy {
  if (raw === undefined) return EMPTY_POLICY;
  if (!isPlainObject(raw)) {
    onInvalid();
    return { ...EMPTY_POLICY, readOnly: true };
  }
  let bad = false;
  let forceReadOnly = false;
  let readOnly = false;
  let draftOnly = false;
  let list: string[] | null = null;
  let listInvalid = false;
  const caps: Partial<Record<QuotaAction, number>> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (k === 'readOnly' || k === 'draftOnly') {
      const r = PolicyFlagZ.safeParse(v);
      if (!r.success) { bad = true; forceReadOnly = true; }
      else if (k === 'readOnly') readOnly = r.data;
      else draftOnly = r.data;
    } else if (k === 'outboundAllowlist') {
      const r = PolicyAllowlistZ.safeParse(v);
      const parsed = r.success ? r.data.map((a) => normalizeAddress(a)) : null;
      if (parsed === null || parsed.some((a) => a === null)) { bad = true; list = []; listInvalid = true; }
      else list = [...new Set(parsed as string[])];
    } else if (k === 'dailyCaps') {
      if (!isPlainObject(v)) { bad = true; forceReadOnly = true; continue; }
      for (const [a, n] of Object.entries(v)) {
        if (!QUOTA_ACTION_SET.has(a)) { bad = true; forceReadOnly = true; continue; }
        const action = a as QuotaAction;
        const r = PolicyCapZ.safeParse(n);
        if (r.success && r.data <= QUOTA_MAX_DAILY[action]) caps[action] = r.data;
        else { bad = true; caps[action] = 0; }
      }
    } else {
      bad = true;
      forceReadOnly = true;
    }
  }
  if (bad) onInvalid();
  return { readOnly: readOnly || forceReadOnly, draftOnly, outboundAllowlist: list, outboundAllowlistInvalid: listInvalid, dailyCaps: caps };
}

/** Tags of an account or binding: 1..8, valid syntax, all declared. Raises the code and returns null otherwise. */
function parseTags(raw: unknown, vocabulary: ReadonlySet<string>, raise: (code: 'tags_invalid' | 'tag_undeclared') => void): Tag[] | null {
  if (!Array.isArray(raw) || raw.length < 1 || raw.length > MAX_TAGS || !raw.every((t) => TagZ.safeParse(t).success)) {
    raise('tags_invalid');
    return null;
  }
  const tags = raw as string[];
  if (tags.some((t) => !vocabulary.has(t))) {
    raise('tag_undeclared');
    return null;
  }
  return [...new Set(tags)];
}

// ---------------------------------------------------------------------------------------------
// OAuth apps

/** Today's GUID, tenant and client-id rules (src/core/config.ts), applied after the shape; null when invalid. */
function parseOAuthApp(raw: unknown): GatewayOAuthApp | null {
  if (!isPlainObject(raw)) return null;
  const r = OAuthAppZ.safeParse(raw);
  if (!r.success) return null;
  if (r.data.provider === 'microsoft') {
    const tenant = r.data.tenant.trim().toLowerCase();
    const clientId = r.data.clientId.trim();
    if (!isValidM365Tenant(tenant) || !isValidM365ClientId(clientId)) return null;
    return { provider: 'microsoft', tenant, clientId: clientId.toLowerCase(), clientSecret: r.data.clientSecret };
  }
  const clientId = r.data.clientId.trim();
  if (!isValidGoogleClientId(clientId)) return null;
  return { provider: 'google', clientId, clientSecret: r.data.clientSecret };
}

// ---------------------------------------------------------------------------------------------
// Legacy synthesis (GATEWAY-DESIGN §7.5)

export interface Synthesized {
  accounts: GatewayAccount[];
  oauthApps: Record<string, GatewayOAuthApp>;
  /** cfg's outbound allowlist, and whether OUTBOUND_ALLOWLIST was invalid. */
  outboundAllowlist: string[];
  outboundAllowlistInvalid: boolean;
  linkedTokenKeyStrong: boolean;
  /** Tags the synthesized accounts use (they count as declared). */
  tagsUsed: Tag[];
}

/** `k1.<path>` (today's calendar id) → `k2.icloud.<path>` (the v2 id of the `icloud` account). A plain prefix rewrite. */
export function k1ToK2Icloud(id: string): string {
  return id.startsWith('k1.') ? `k2.icloud.${id.slice(3)}` : id;
}

/** Builds the accounts today's env vars describe, from the parsed `Config` (never from env directly). */
export function synthesizeFromLegacy(cfg: Config): Synthesized {
  const accounts: GatewayAccount[] = [];
  const oauthApps: Record<string, GatewayOAuthApp> = {};
  const tagsUsed: Tag[] = [];
  const f = cfg.flags;

  if (cfg.mail !== null || cfg.dav !== null) {
    const address = cfg.mail?.address ?? null;
    const dailyCaps: Partial<Record<QuotaAction, number>> = {};
    for (const a of QUOTA_ACTIONS) {
      const v = cfg.limits[QUOTA_LIMIT_FIELDS[a]];
      if (v !== null) dailyCaps[a] = v;
    }
    const tags = ['personal'];
    const services: Partial<Record<CategoryId, GatewayBinding>> = {};
    if (cfg.mail !== null && cfg.hasApplePassword) {
      services.mail = {
        category: 'mail', connector: 'icloud-mail', tags,
        ops: { read: f['mail.read'], write: f['mail.write'], send: f['mail.send'] },
        // Today's two logins, copied field for field: IMAP as cfg.mail.imapUser, SMTP as cfg.mail.smtpUser (always set, even
        // when equal, so the session descriptor built from this binding is the Config-derived one by construction).
        username: cfg.mail.imapUser, smtpUsername: cfg.mail.smtpUser, secret: 'APPLE_APP_PASSWORD',
        settings: { maxConnections: cfg.imapMaxConnections, mailboxOverrides: { ...cfg.mailboxOverrides } },
      };
    }
    if (cfg.dav !== null && cfg.hasApplePassword) {
      services.calendar = {
        category: 'calendar', connector: 'icloud-calendar', tags,
        ops: { read: f['calendar.read'], write: f['calendar.write'], send: false },
        username: cfg.dav.user, smtpUsername: null, secret: 'APPLE_APP_PASSWORD',
        settings: { writableShared: [...cfg.calendarWriteShared].map(k1ToK2Icloud) },
      };
      services.contacts = {
        category: 'contacts', connector: 'icloud-contacts', tags,
        ops: { read: f['contacts.read'], write: f['contacts.write'], send: false },
        username: cfg.dav.user, smtpUsername: null, secret: 'APPLE_APP_PASSWORD', settings: {},
      };
    }
    accounts.push({
      id: 'icloud', label: 'iCloud', tags, address,
      selfAliases: [...cfg.selfAddresses].filter((a) => a !== address), timeZone: null,
      policy: { ...EMPTY_POLICY, dailyCaps },
      auth: { kind: 'password', username: cfg.mail?.imapUser ?? cfg.dav?.user ?? '', secret: 'APPLE_APP_PASSWORD' },
      services,
    });
    tagsUsed.push('personal');
  }

  const m365 = cfg.linked.m365;
  if (m365 !== null) {
    oauthApps.m365 = { provider: 'microsoft', tenant: m365.tenant, clientId: m365.clientId, clientSecret: 'M365_CLIENT_SECRET' };
    const services: Partial<Record<CategoryId, GatewayBinding>> = {};
    if (m365.hasSecret) {
      services.mail = { category: 'mail', connector: 'graph-mail', tags: ['work'], ops: { read: f['m365.mail.read'], write: false, send: false },
        username: null, smtpUsername: null, secret: 'M365_CLIENT_SECRET', settings: {} };
    }
    accounts.push({ id: 'm365', label: 'Microsoft 365', tags: ['work'], address: m365.address, selfAliases: [], timeZone: null,
      policy: EMPTY_POLICY, auth: { kind: 'oauth2', app: 'm365' }, services });
  }
  const gmail = cfg.linked.gmail;
  if (gmail !== null) {
    oauthApps.gmail = { provider: 'google', clientId: gmail.clientId, clientSecret: 'GMAIL_CLIENT_SECRET' };
    const services: Partial<Record<CategoryId, GatewayBinding>> = {};
    if (gmail.hasSecret) {
      services.mail = { category: 'mail', connector: 'gmail-mail', tags: ['work'], ops: { read: f['gmail.mail.read'], write: false, send: false },
        username: null, smtpUsername: null, secret: 'GMAIL_CLIENT_SECRET', settings: {} };
    }
    accounts.push({ id: 'gmail', label: 'Gmail', tags: ['work'], address: gmail.address, selfAliases: [], timeZone: null,
      policy: EMPTY_POLICY, auth: { kind: 'oauth2', app: 'gmail' }, services });
  }
  if (m365 !== null || gmail !== null) tagsUsed.push('work');

  return {
    accounts, oauthApps, tagsUsed,
    outboundAllowlist: [...cfg.allowlist], outboundAllowlistInvalid: cfg.problems.includes('allowlist_invalid'),
    linkedTokenKeyStrong: cfg.linked.hasKey,
  };
}

// ---------------------------------------------------------------------------------------------
// Legacy safety layer (GATEWAY-DESIGN §7.6, SEC-102)

const LEGACY_SWITCHES: readonly (readonly [string, CategoryId, OpClass])[] = [
  ['CAP_MAIL_READ', 'mail', 'read'], ['CAP_MAIL_WRITE', 'mail', 'write'], ['CAP_MAIL_SEND', 'mail', 'send'],
  ['CAP_CALENDAR_READ', 'calendar', 'read'], ['CAP_CALENDAR_WRITE', 'calendar', 'write'],
  ['CAP_CONTACTS_READ', 'contacts', 'read'], ['CAP_CONTACTS_WRITE', 'contacts', 'write'],
];
const LINKED_SWITCHES: readonly (readonly [string, ConnectorId])[] = [['CAP_M365_MAIL_READ', 'graph-mail'], ['CAP_GMAIL_MAIL_READ', 'gmail-mail']];
/** Legacy variables that restrict nothing once accounts are declared (§7.6): removable when present. */
const NON_SAFETY_LEGACY_VARS: ReadonlySet<string> = new Set([
  'MAIL_ADDRESS', 'IMAP_USERNAME', 'DAV_USERNAME', 'M365_MAIL_ADDRESS', 'M365_TENANT_ID', 'M365_CLIENT_ID', 'GMAIL_ADDRESS',
  'GMAIL_CLIENT_ID', 'IMAP_MAX_CONNECTIONS', 'CALENDAR_WRITE_SHARED',
]);

/**
 * The legacy safety variables still present in `env`, as a restrictive layer (`cfg` = getConfig(env), which already
 * parsed them with today's rules). `mailboxOverrides.applied` is filled in by the declared-mode loader.
 */
export function legacyLayer(env: Env, cfg: Config): LegacyLayer {
  const e = env as unknown as Record<string, unknown>;
  const present = (v: unknown): boolean => v !== undefined && v !== null;
  const status = new Map<string, 'restricting' | 'removable'>();

  const rawAllow = e.OUTBOUND_ALLOWLIST;
  const outboundAllowlist = typeof rawAllow === 'string'
    ? { addresses: [...cfg.allowlist], invalid: cfg.problems.includes('allowlist_invalid') } : null;
  if (outboundAllowlist !== null) status.set('OUTBOUND_ALLOWLIST', 'restricting');

  const dailyCaps: Partial<Record<QuotaAction, number>> = {};
  for (const a of QUOTA_ACTIONS) {
    const field = QUOTA_LIMIT_FIELDS[a];
    const variable = DAILY_CAP_SETTINGS[field].variable;
    const v = e[variable];
    if (!present(v)) continue;
    if (typeof v === 'string' && v.trim() === '') { status.set(variable, 'removable'); continue; }
    dailyCaps[a] = cfg.limits[field] ?? 0;
    status.set(variable, 'restricting');
  }

  const opsOff: { category: CategoryId; op: OpClass }[] = [];
  for (const [variable, category, op] of LEGACY_SWITCHES) {
    const v = e[variable];
    if (v === undefined) continue;   // only an undefined variable is absent: today's parser reads null or any non-"true" value as off
    if (v === 'true') { status.set(variable, 'removable'); continue; }
    opsOff.push({ category, op });
    status.set(variable, 'restricting');
  }
  const connectorReadOff: ConnectorId[] = [];
  for (const [variable, connector] of LINKED_SWITCHES) {
    const v = e[variable];
    if (v === undefined) continue;   // as above
    if (v === 'true') { status.set(variable, 'removable'); continue; }
    connectorReadOff.push(connector);
    status.set(variable, 'restricting');
  }

  let mailboxOverrides: LegacyLayer['mailboxOverrides'] = null;
  const rawOverrides = e.MAILBOX_OVERRIDES;
  if (typeof rawOverrides === 'string' && rawOverrides.trim() !== '') {
    const invalid = cfg.problems.includes('mailbox_overrides_invalid');
    mailboxOverrides = { overrides: invalid ? {} : { ...cfg.mailboxOverrides }, invalid, applied: false };
    status.set('MAILBOX_OVERRIDES', 'restricting');
  } else if (present(rawOverrides)) {
    status.set('MAILBOX_OVERRIDES', 'removable');
  }
  for (const v of NON_SAFETY_LEGACY_VARS) if (present(e[v])) status.set(v, 'removable');

  const restricting: string[] = [];
  const removable: string[] = [];
  for (const v of CONFIG_VARS) {
    const s = status.get(v);
    if (s === 'restricting') restricting.push(v);
    else if (s === 'removable') removable.push(v);
  }
  return { outboundAllowlist, dailyCaps, opsOff, connectorReadOff, mailboxOverrides, restricting, removable };
}

// ---------------------------------------------------------------------------------------------
// Declared mode (GATEWAY-DESIGN §7.3)

interface DeclaredContext {
  env: Env;
  publicHostname: string;
  vocabulary: ReadonlySet<string>;
  apps: Readonly<Record<string, GatewayOAuthApp>>;
  invalidApps: ReadonlySet<string>;
  issues: Issues;
}

function parseBinding(ctx: DeclaredContext, account: { id: string; tags: Tag[]; auth: GatewayAuth }, category: CategoryId,
  raw: unknown): GatewayBinding | null {
  const f = { account: account.id, category };
  const raise = (code: ConfigIssueCode): null => { ctx.issues.add(code, f); return null; };
  const spec = isPlainObject(raw) && typeof raw.connector === 'string' ? connectorSpec(raw.connector) : null;
  if (spec === null) return raise('connector_unknown');
  if (spec.category !== category) return raise('connector_category_mismatch');
  const shell = BindingZ.safeParse(raw);
  if (!shell.success) return raise('config_invalid');
  const b = shell.data;

  let tags = account.tags;
  if (b.tags !== undefined) {
    const t = parseTags(b.tags, ctx.vocabulary, (code) => ctx.issues.add(code, f));
    if (t === null) return null;
    tags = t;
  }

  if (spec.auth !== account.auth.kind) return raise('auth_kind_mismatch');
  let username: string | null = null;
  let smtpUsername: string | null = null;
  let secret: string | null = null;
  if (account.auth.kind === 'password') {
    let own: { username?: string; smtpUsername?: string; secret?: string } = {};
    if (b.auth !== undefined) {
      const r = BindingAuthZ.safeParse(b.auth);
      if (!r.success) return raise('config_invalid');
      own = r.data;
    }
    // An SMTP login only means something on a connector that sends (icloud-mail, imap); anywhere else it is a shape
    // failure of the binding's auth, handled like any other (config_invalid, binding dropped).
    if (own.smtpUsername !== undefined && !spec.ops.send) return raise('config_invalid');
    username = own.username ?? account.auth.username;
    smtpUsername = own.smtpUsername ?? null;
    secret = own.secret ?? account.auth.secret;
  } else if (account.auth.kind === 'oauth2') {
    if (b.auth !== undefined) return raise('auth_kind_mismatch');
    const app = Object.hasOwn(ctx.apps, account.auth.app) ? ctx.apps[account.auth.app] : undefined;
    if (app === undefined || app.provider !== spec.provider) return raise('auth_kind_mismatch');
    secret = app.clientSecret;
  } else {
    return raise('auth_kind_mismatch');   // no connector uses custom auth yet
  }

  // Settings must be a plain object when given (a Map, class instance or custom prototype is not; null is not "absent").
  const rawSettings = b.settings === undefined ? {} : b.settings;
  if (!isPlainObject(rawSettings)) return raise('connector_settings_invalid');
  const s = spec.settings.safeParse(rawSettings);
  if (!s.success || !isPlainObject(s.data)) return raise('connector_settings_invalid');
  const settings = s.data;
  const host = checkSettingsHosts(spec, settings, ctx.publicHostname);
  if (host !== null) return raise(host);
  const sc = checkSecretName(secret, ctx.env);
  if (sc !== null) return raise(sc);

  const ops = { read: b.ops?.read ?? true, write: b.ops?.write ?? false, send: b.ops?.send ?? false };
  for (const op of OP_CLASSES) {
    if (ops[op] && !spec.ops[op]) { ops[op] = false; ctx.issues.add('ops_unsupported', f); }
  }
  return { category, connector: (raw as { connector: ConnectorId }).connector, tags, ops, username, smtpUsername, secret, settings };
}

function parseAccount(ctx: DeclaredContext, id: string, raw: Record<string, unknown>): GatewayAccount | null {
  const f = { account: id };
  const raise = (code: ConfigIssueCode): null => { ctx.issues.add(code, f); return null; };
  const shell = AccountSpecZ.safeParse(raw);
  if (!shell.success) return raise('config_invalid');
  const a = shell.data;
  const tags = parseTags(a.tags, ctx.vocabulary, (code) => ctx.issues.add(code, f));
  if (tags === null) return null;

  let address: string | null = null;
  if (a.address !== undefined) {
    address = normalizeAddress(a.address);
    if (address === null) return raise('config_invalid');
  }
  const aliases = (a.selfAliases ?? []).map((x) => normalizeAddress(x));
  if (aliases.some((x) => x === null)) return raise('config_invalid');
  const selfAliases = [...new Set(aliases as string[])].filter((x) => x !== address);

  const policy = parsePolicy(a.policy, () => ctx.issues.add('policy_invalid', f));

  const ar = AuthZ.safeParse(a.auth);
  if (!ar.success) return raise('config_invalid');
  let auth: GatewayAuth;
  if (ar.data.kind === 'oauth2') {
    if (ctx.invalidApps.has(ar.data.app)) return raise('oauth_app_invalid');
    if (!Object.hasOwn(ctx.apps, ar.data.app)) return raise('oauth_app_unknown');
    auth = { kind: 'oauth2', app: ar.data.app };
  } else if (ar.data.kind === 'password') {
    auth = { kind: 'password', username: ar.data.username, secret: ar.data.secret };
  } else {
    auth = { kind: 'custom', secrets: { ...ar.data.secrets } };
  }

  const services: Partial<Record<CategoryId, GatewayBinding>> = {};
  for (const [category, rawBinding] of Object.entries(a.services)) {
    const c = CategoryIdZ.safeParse(category);
    if (!c.success) { ctx.issues.add('connector_category_mismatch', f); continue; }
    const b = parseBinding(ctx, { id, tags, auth }, c.data, rawBinding);
    if (b !== null) services[c.data] = b;
  }
  return { id, label: a.label, tags, address, selfAliases, timeZone: a.timeZone ?? null, policy, auth, services };
}

// ---------------------------------------------------------------------------------------------
// The model

function deepFreeze<T>(v: T): T {
  if (typeof v === 'object' && v !== null && !Object.isFrozen(v)) {
    Object.freeze(v);
    for (const x of Object.values(v as Record<string, unknown>)) deepFreeze(x);
  }
  return v;
}

function invalidModel(linkedTokenKeyStrong: boolean): GatewayConfig {
  return deepFreeze({
    version: 1, mode: 'invalid', tags: {}, global: { policy: { ...EMPTY_POLICY, readOnly: true }, fanoutMaxAccounts: FANOUT_DEFAULT },
    oauthApps: {}, accounts: [], legacy: null, linkedTokenKeyStrong, issues: [{ code: 'config_invalid' }],
  } satisfies GatewayConfig);
}

/**
 * Validates `literal` (the config file's default export) against `env` and `cfg` (= getConfig(env)) and builds the
 * model. Pure: no memo, no logging. Never throws (any internal failure gives the `config_invalid` model).
 */
export function buildGatewayConfig(literal: unknown, env: Env, cfg: Config): GatewayConfig {
  try {
    const top = PyramidConfigZ.safeParse(literal);
    if (!top.success) return invalidModel(cfg.linked.hasKey);
    const file = top.data;
    const issues = new Issues();

    // Tag vocabulary and tag policies.
    const tagModel: Record<Tag, { description: string | null; policy: GatewayPolicy | null }> = {};
    for (const [tag, t] of Object.entries(file.tags)) {
      tagModel[tag] = { description: t.description ?? null,
        policy: t.policy === undefined ? null : parsePolicy(t.policy, () => issues.add('policy_invalid', { tag })) };
    }

    // Global settings.
    let globalPolicy = parsePolicy(file.global?.policy, () => issues.add('policy_invalid'));
    const fan: unknown = file.global?.fanout?.maxAccounts;
    let fanoutMaxAccounts = FANOUT_DEFAULT;
    if (fan !== undefined) {
      // A fractional, out-of-range, NaN or non-number cap raises its own issue (default kept); the rest of the file still validates.
      if (typeof fan === 'number' && Number.isInteger(fan) && fan >= FANOUT_MIN && fan <= FANOUT_MAX) fanoutMaxAccounts = fan;
      else issues.add('fanout_cap_invalid');
    }

    // OAuth apps (validated in both modes; used by declared accounts).
    const apps: Record<string, GatewayOAuthApp> = {};
    const invalidApps = new Set<string>();
    for (const [key, raw] of Object.entries(file.oauthApps ?? {})) {
      const app = AccountIdZ.safeParse(key).success ? parseOAuthApp(raw) : null;
      if (app === null) { invalidApps.add(key); issues.add('oauth_app_invalid'); }
      else apps[key] = app;
    }

    let accounts: GatewayAccount[];
    let oauthApps: Record<string, GatewayOAuthApp>;
    let legacy: LegacyLayer | null = null;
    let mode: GatewayConfig['mode'];

    if (file.accounts.length === 0 && file.legacyEnv !== 'off') {
      // Synthesis mode (§7.5).
      mode = 'synthesized';
      const syn = synthesizeFromLegacy(cfg);
      accounts = syn.accounts;
      oauthApps = syn.oauthApps;
      for (const t of syn.tagsUsed) if (tagModel[t] === undefined) tagModel[t] = { description: null, policy: null };
      // The env allowlist is the global list; a list in the file can only narrow it.
      const fileList = globalPolicy.outboundAllowlist;
      const envList = syn.outboundAllowlist;
      globalPolicy = {
        ...globalPolicy,
        outboundAllowlist: fileList === null ? envList : envList.filter((x) => fileList.includes(x)),
        outboundAllowlistInvalid: globalPolicy.outboundAllowlistInvalid || syn.outboundAllowlistInvalid,
      };
    } else {
      // Declared mode (§7.3, §7.6).
      mode = 'declared';
      oauthApps = apps;
      const ctx: DeclaredContext = { env, publicHostname: cfg.hostname, vocabulary: new Set(Object.keys(tagModel)), apps, invalidApps, issues };
      const counts = new Map<string, number>();
      for (const raw of file.accounts) {
        const id = isPlainObject(raw) ? raw.id : undefined;
        if (AccountIdZ.safeParse(id).success) counts.set(id as string, (counts.get(id as string) ?? 0) + 1);
      }
      accounts = [];
      for (const raw of file.accounts) {
        const idr = isPlainObject(raw) ? AccountIdZ.safeParse(raw.id) : null;
        if (idr === null || !idr.success) { issues.add('account_id_invalid'); continue; }
        if ((counts.get(idr.data) ?? 0) > 1) { issues.add('account_id_duplicate', { account: idr.data }); continue; }
        const acct = parseAccount(ctx, idr.data, raw as Record<string, unknown>);
        if (acct !== null) accounts.push(acct);
      }
      const layer = legacyLayer(env, cfg);
      let applied = false;
      const icloudMail = accounts.find((x) => x.id === 'icloud')?.services.mail;
      if (layer.mailboxOverrides !== null && !layer.mailboxOverrides.invalid && icloudMail !== undefined
        && (icloudMail.connector === 'icloud-mail' || icloudMail.connector === 'imap') && icloudMail.settings.mailboxOverrides === undefined) {
        (icloudMail as { settings: Record<string, unknown> }).settings = { ...icloudMail.settings, mailboxOverrides: { ...layer.mailboxOverrides.overrides } };
        applied = true;
      }
      legacy = layer.mailboxOverrides === null ? layer : { ...layer, mailboxOverrides: { ...layer.mailboxOverrides, applied } };
      for (const variable of layer.restricting) issues.add('legacy_env_restricting', { variable });
    }

    return deepFreeze({
      version: 1, mode, tags: tagModel, global: { policy: globalPolicy, fanoutMaxAccounts }, oauthApps, accounts, legacy,
      linkedTokenKeyStrong: cfg.linked.hasKey, issues: issues.list,
    } satisfies GatewayConfig);
  } catch {
    return invalidModel(false);
  }
}

// ---------------------------------------------------------------------------------------------
// Memo (per isolate)

/** Every secret name the literal references (password secrets, per-binding secrets, OAuth client secrets). */
function referencedSecretNames(literal: unknown): string[] {
  const out = new Set<string>();
  const take = (v: unknown): void => { if (typeof v === 'string' && SecretNameZ.safeParse(v).success && out.size < 256) out.add(v); };
  try {
    if (!isPlainObject(literal)) return [];
    if (isPlainObject(literal.oauthApps)) for (const app of Object.values(literal.oauthApps)) if (isPlainObject(app)) take(app.clientSecret);
    if (Array.isArray(literal.accounts)) {
      for (const acct of literal.accounts) {
        if (!isPlainObject(acct)) continue;
        if (isPlainObject(acct.auth)) {
          take(acct.auth.secret);
          if (isPlainObject(acct.auth.secrets)) for (const s of Object.values(acct.auth.secrets)) take(s);
        }
        if (isPlainObject(acct.services)) {
          for (const b of Object.values(acct.services)) if (isPlainObject(b) && isPlainObject(b.auth)) take(b.auth.secret);
        }
      }
    }
  } catch {
    return [...out];
  }
  return [...out].sort();
}

function presenceOf(env: Env, names: readonly string[]): string {
  return names.map((n) => (isSecretSet(env, n) ? '1' : '0')).join('');
}

let memo: { cfg: Config; generation: number; names: readonly string[]; presence: string; model: GatewayConfig } | null = null;

/**
 * The gateway model for `env`. Memoized per isolate: reused only while getConfig(env) returns the same `Config` object,
 * the test override is unchanged, and the presence of every secret the literal names is unchanged. Never throws
 * (outside the test seam's forced failure).
 */
export function getGatewayConfig(env: Env): GatewayConfig {
  const override = isTestMode() ? gatewayOverride : null;
  if (override !== null && override.failWith !== null) throw override.failWith;
  let cfg: Config;
  try {
    cfg = getConfig(env);
  } catch {
    return invalidModel(false);
  }
  return getGatewayConfigFor(env, cfg);
}

/**
 * The gateway model for `env`, derived from `cfg` (the `Config` the caller already holds: getConfig(env) in the Worker,
 * a parsed test Config in tests). Same memo and test seam as getGatewayConfig. Never throws (outside the test seam's
 * forced failure).
 */
export function getGatewayConfigFor(env: Env, cfg: Config): GatewayConfig {
  const override = isTestMode() ? gatewayOverride : null;
  if (override !== null && override.failWith !== null) throw override.failWith;
  try {
    const generation = overrideGeneration;
    if (memo !== null && memo.cfg === cfg && memo.generation === generation && memo.presence === presenceOf(env, memo.names)) return memo.model;
    const literal = override !== null ? override.literal : shippedConfig;
    const names = referencedSecretNames(literal);
    const model = buildGatewayConfig(literal, env, cfg);
    memo = { cfg, generation, names, presence: presenceOf(env, names), model };
    return model;
  } catch {
    return invalidModel(false);
  }
}
