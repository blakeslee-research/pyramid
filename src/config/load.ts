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
//
// Run 2 (S2): the PANEL OVERLAY. When `cfg` carries stored settings (`cfg.panel`, set by withSettings in
// src/core/config.ts), both modes add, after the file and the environment:
//  - the panel's apps (GatewayPanelOAuthApp) and accounts (`source: 'panel'`, one mail binding on graph-mail or gmail-mail,
//    tagged `work`; none when the account is switched off), each id colliding with a deployment one dropped
//    (`panel_id_conflict`);
//  - the panel's iCloud switches as a MEET on the `icloud` account (they only restrict: an op stays on only when the
//    deployment and the switch both allow it; read-only and draft-only are OR'ed; switched off = every op off, read-only);
//  - S5a: the panel's accounts at other providers (`source: 'panel'`, auth kind 'password', up to three bindings: imap, caldav
//    and carddav, or the three icloud presets for a further Apple Account; the secret of each is the sealed password's name);
//  - the panel's global daily caps (minimum with the file's) and, in declared mode, its global allowlist (intersected with
//    the file's; in synthesis mode the overlaid cfg.allowlist already is the panel list under the legacy ceiling);
//  - one issue per unreadable section (`settings_section_unreadable`) or for an unavailable store (`settings_unavailable`).
// The panel's values went through the settings validator (src/settings/validate.ts) and are re-checked here by the same
// policy parser as the file's, so they fail closed the same way. With no stored settings, nothing here changes.
import { normalizeAddress } from '../core/address';
import { CONFIG_VARS, DAILY_CAP_SETTINGS, getConfig, isValidGoogleClientId, isValidM365ClientId, isValidM365Tenant,
  modelConfigOf, type Config, type PanelOverlay } from '../core/config';
import type { Env } from '../core/env';
import { checkOwnerHost, checkOwnerUrl, checkProviderHost } from '../core/owner-host';
import { secretPresent } from '../core/secrets';
import { connectorSpec, OP_CLASSES, type CategoryId, type ConnectorId, type ConnectorSpec,
  type OpClass } from './connectors';
import shippedConfig from './pyramid.config';
import {
  AccountIdZ, AccountSpecZ, AuthZ, BindingAuthZ, BindingZ, CategoryIdZ, FANOUT_DEFAULT, FANOUT_MAX, FANOUT_MIN, MAX_TAGS,
  OAuthAppZ, PolicyAllowlistZ, PolicyCapZ, PolicyFlagZ, PyramidConfigZ, QUOTA_ACTIONS, QUOTA_LIMIT_FIELDS, QUOTA_MAX_DAILY,
  SecretNameZ, TagZ, isPanelOAuthApp,
  type ConfigIssue, type ConfigIssueCode, type GatewayAccount, type GatewayAuth, type GatewayBinding, type GatewayConfig,
  type GatewayOAuthApp, type GatewayPanelOAuthApp, type GatewayPolicy, type LegacyLayer, type QuotaAction, type Tag,
} from './schema';
import type { AccountSwitches, PanelAccount } from '../settings/doc';
import type { ProviderAccount } from '../settings/provider-doc';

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

// The owner-host rule lives in src/core/owner-host.ts (S4: web tools use it too); re-exported here for its importers.
export { checkOwnerHost, checkOwnerUrl };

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
      id: 'icloud', source: 'env', label: 'iCloud', tags, address,
      selfAliases: [...cfg.selfAddresses].filter((a) => a !== address), timeZone: null,
      policy: { ...EMPTY_POLICY, dailyCaps },
      auth: { kind: 'password', username: cfg.mail?.imapUser ?? cfg.dav?.user ?? '', secret: 'APPLE_APP_PASSWORD' },
      services,
    });
    tagsUsed.push('personal');
  }
  // Google and Microsoft accounts are no longer synthesized from the environment (Run 2, S2): they come from the panel
  // (the overlay in buildGatewayConfig).

  return {
    accounts, oauthApps, tagsUsed,
    outboundAllowlist: [...cfg.allowlist], outboundAllowlistInvalid: cfg.problems.includes('allowlist_invalid'),
    linkedTokenKeyStrong: cfg.linkedTokenKeyStrong,
  };
}

// ---------------------------------------------------------------------------------------------
// Legacy safety layer (GATEWAY-DESIGN §7.6, SEC-102)

const LEGACY_SWITCHES: readonly (readonly [string, CategoryId, OpClass])[] = [
  ['CAP_MAIL_READ', 'mail', 'read'], ['CAP_MAIL_WRITE', 'mail', 'write'], ['CAP_MAIL_SEND', 'mail', 'send'],
  ['CAP_CALENDAR_READ', 'calendar', 'read'], ['CAP_CALENDAR_WRITE', 'calendar', 'write'],
  ['CAP_CONTACTS_READ', 'contacts', 'read'], ['CAP_CONTACTS_WRITE', 'contacts', 'write'],
];
/** Legacy variables that restrict nothing once accounts are declared (§7.6): removable when present. */
const NON_SAFETY_LEGACY_VARS: ReadonlySet<string> = new Set([
  'MAIL_ADDRESS', 'IMAP_USERNAME', 'DAV_USERNAME', 'IMAP_MAX_CONNECTIONS', 'CALENDAR_WRITE_SHARED',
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
  return { outboundAllowlist, dailyCaps, opsOff, mailboxOverrides, restricting, removable };
}

// ---------------------------------------------------------------------------------------------
// Declared mode (GATEWAY-DESIGN §7.3)

interface DeclaredContext {
  env: Env;
  publicHostname: string;
  vocabulary: ReadonlySet<string>;
  apps: Readonly<Record<string, GatewayOAuthApp>>;
  invalidApps: ReadonlySet<string>;
  /** S5a: iCloud's password is stored on the panel, so the `icloud` account does not need the Worker secret to be set. */
  icloudPanelPassword: boolean;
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
    if (app === undefined || isPanelOAuthApp(app) || app.provider !== spec.provider) return raise('auth_kind_mismatch');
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
  const onPanel = ctx.icloudPanelPassword && account.id === 'icloud' && secret === 'APPLE_APP_PASSWORD';
  if (sc !== null && !(sc === 'secret_missing' && onPanel)) return raise(sc);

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
  return { id, source: 'env', label: a.label, tags, address, selfAliases, timeZone: a.timeZone ?? null, policy, auth, services };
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

function invalidModel(linkedTokenKeyStrong: boolean, panelRev: number | null = null): GatewayConfig {
  return deepFreeze({
    version: 1, mode: 'invalid', tags: {}, global: { policy: { ...EMPTY_POLICY, readOnly: true }, fanoutMaxAccounts: FANOUT_DEFAULT },
    oauthApps: {}, accounts: [], legacy: null, linkedTokenKeyStrong, panelRev, issues: [{ code: 'config_invalid' }],
  } satisfies GatewayConfig);
}

// ---------------------------------------------------------------------------------------------
// The panel overlay (Run 2, S2; see the header)

/** The tag every panel account carries (declared by the shipped config; added to the vocabulary when missing). */
export const PANEL_ACCOUNT_TAG = 'work';

/** The mail connector of a panel app's provider. */
export function panelMailConnector(provider: 'microsoft' | 'google'): ConnectorId {
  return provider === 'microsoft' ? 'graph-mail' : 'gmail-mail';
}

/** The iCloud switches as a meet on an account: they only ever turn things off. */
function meetSwitches(acct: GatewayAccount, sw: Readonly<AccountSwitches>): GatewayAccount {
  const services: Partial<Record<CategoryId, GatewayBinding>> = {};
  for (const [c, b] of Object.entries(acct.services) as [CategoryId, GatewayBinding | undefined][]) {
    if (b === undefined) continue;
    const on = sw.enabled === true;
    services[c] = { ...b, ops: {
      read: b.ops.read && on && sw.ops.read === true,
      write: b.ops.write && on && sw.ops.write === true,
      send: b.ops.send && on && sw.ops.send === true,
    } };
  }
  const policy: GatewayPolicy = { ...acct.policy,
    readOnly: acct.policy.readOnly || sw.readOnly !== false || sw.enabled !== true,
    draftOnly: acct.policy.draftOnly || sw.draftOnly !== false };
  return { ...acct, policy, services };
}

/** One panel account as a gateway account, its policy parsed by the file's policy parser (fails closed the same way). */
function panelAccount(a: Readonly<PanelAccount>, app: GatewayPanelOAuthApp, issues: Issues): GatewayAccount {
  const rawPolicy: Record<string, unknown> = { readOnly: a.readOnly, draftOnly: a.draftOnly };
  if (a.outboundAllowlist !== undefined) rawPolicy.outboundAllowlist = [...a.outboundAllowlist];
  if (a.dailyCaps !== undefined) rawPolicy.dailyCaps = { ...a.dailyCaps };
  const policy = parsePolicy(rawPolicy, () => issues.add('policy_invalid', { account: a.id }));
  const tags = [PANEL_ACCOUNT_TAG];
  const services: Partial<Record<CategoryId, GatewayBinding>> = {};
  if (a.enabled === true) {
    services.mail = {
      category: 'mail', connector: panelMailConnector(app.provider), tags,
      ops: { read: a.ops.read === true, write: a.ops.write === true, send: a.ops.send === true },
      // The client secret is a sealed panel secret (app.secretRef), never a Worker secret name.
      username: null, smtpUsername: null, secret: null, settings: {},
    };
  }
  return {
    id: a.id, source: 'panel', label: a.label, tags,
    // The login hint, display only: the signed-in address is the link's (`links.address`), never this.
    address: a.loginHint ?? null, selfAliases: [], timeZone: null,
    policy, auth: { kind: 'oauth2', app: a.app }, services,
  };
}

/** The account policy of a panel account, parsed by the file's policy parser (fails closed the same way). */
function panelPolicy(a: Readonly<Pick<ProviderAccount, 'id' | 'readOnly' | 'draftOnly' | 'outboundAllowlist' | 'dailyCaps'>>, issues: Issues): GatewayPolicy {
  const raw: Record<string, unknown> = { readOnly: a.readOnly, draftOnly: a.draftOnly };
  if (a.outboundAllowlist !== undefined) raw.outboundAllowlist = [...a.outboundAllowlist];
  if (a.dailyCaps !== undefined) raw.dailyCaps = { ...a.dailyCaps };
  return parsePolicy(raw, () => issues.add('policy_invalid', { account: a.id }));
}

/** `k1.<path>` (a calendar id of the account, as stored) → `k2.<account>.<path>`. */
function k1ToK2(account: string, id: string): string {
  return id.startsWith('k1.') ? `k2.${account}.${id.slice(3)}` : id;
}

/**
 * S5a: one account at another provider as a gateway account. Kind 'standard' uses the generic connectors on the owner's
 * servers, kind 'icloud' the iCloud presets (their hosts are in their declarations). A service whose settings the connector's
 * own schema refuses, or whose server this deployment may not name (its own host name: only the deployment knows it), is left
 * out with an issue. Switched off: no binding at all. The bindings' secret is the NAME of the sealed password; the hosts and
 * user names a session or request uses come from the login object (src/core/config.ts), never from here.
 */
function providerAccount(a: Readonly<ProviderAccount>, publicHostname: string, issues: Issues): GatewayAccount {
  const tags = [a.tag];
  const services: Partial<Record<CategoryId, GatewayBinding>> = {};
  const own = a.kind === 'icloud';
  const add = (category: CategoryId, connector: ConnectorId, ops: GatewayBinding['ops'], hosts: readonly string[], rawSettings: Record<string, unknown>): void => {
    const f = { account: a.id, category };
    const spec = connectorSpec(connector);
    const s = spec?.settings.safeParse(rawSettings);
    if (spec === null || s === undefined || !s.success || !isPlainObject(s.data)) { issues.add('connector_settings_invalid', f); return; }
    if (!own) {
      const problems = hosts.map((h) => checkProviderHost(h, publicHostname)).filter((p) => p !== null);
      if (problems.length > 0) { issues.add(problems[0] === 'host_invalid' ? 'host_invalid' : 'host_forbidden', f); return; }
    }
    services[category] = {
      category, connector, tags, ops, username: a.user, smtpUsername: category === 'mail' ? a.smtpUser : null, secret: a.passwordRef, settings: s.data,
    };
  };
  const rootHost = (root: string): string => { try { return new URL(root).host; } catch { return ''; } };
  if (a.enabled === true) {
    const { mail, calendar, contacts } = a;
    if (mail !== null) {
      const folders = { mailboxOverrides: { ...mail.folders } };
      add('mail', own ? 'icloud-mail' : 'imap', { read: mail.ops.read === true, write: mail.ops.write === true, send: mail.ops.send === true },
        [mail.imapHost, mail.smtpHost], own ? folders : { imapHost: mail.imapHost, smtpHost: mail.smtpHost, smtpPort: mail.smtpPort, ...folders });
    }
    if (calendar !== null) {
      const shared = { writableShared: calendar.shared.map((id) => k1ToK2(a.id, id)) };
      add('calendar', own ? 'icloud-calendar' : 'caldav', { read: calendar.ops.read === true, write: calendar.ops.write === true, send: false },
        [rootHost(calendar.root), ...calendar.hosts], own ? shared : { root: calendar.root, extraHosts: [...calendar.hosts], ...shared });
    }
    if (contacts !== null) {
      add('contacts', own ? 'icloud-contacts' : 'carddav', { read: contacts.ops.read === true, write: contacts.ops.write === true, send: false },
        [rootHost(contacts.root), ...contacts.hosts],
        own ? {} : { root: contacts.root, extraHosts: [...contacts.hosts], ...(contacts.book !== null ? { book: contacts.book } : {}) });
    }
  }
  return {
    id: a.id, source: 'panel', label: a.label, tags, address: a.address, selfAliases: a.aliases.filter((x) => x !== a.address), timeZone: null,
    policy: panelPolicy(a, issues), auth: { kind: 'password', username: a.user, secret: a.passwordRef }, services,
  };
}

interface OverlayTarget {
  publicHostname: string;
  mode: 'synthesized' | 'declared';
  accounts: GatewayAccount[];
  oauthApps: Record<string, GatewayOAuthApp>;
  tagModel: Record<Tag, { description: string | null; policy: GatewayPolicy | null }>;
  globalPolicy: GatewayPolicy;
  issues: Issues;
}

/** Applies `panel` to the model under construction; returns the new global policy. */
function overlayPanel(panel: PanelOverlay, t: OverlayTarget): GatewayPolicy {
  const v = panel.view;
  for (const p of panel.problems) {
    if (p.code === 'settings_section_unreadable') t.issues.add('settings_section_unreadable', p.section !== undefined ? { variable: p.section } : {});
    else if (p.code === 'settings_doc_invalid') t.issues.add('settings_section_unreadable');
    else if (p.code === 'settings_unavailable') t.issues.add('settings_unavailable');
  }
  if (panel.source === 'unavailable') t.issues.add('settings_unavailable');

  // iCloud switches: a meet only.
  if (v.icloud !== null) {
    const i = t.accounts.findIndex((a) => a.id === 'icloud');
    const acct = i >= 0 ? t.accounts[i] : undefined;
    if (acct !== undefined) t.accounts[i] = meetSwitches(acct, v.icloud);
  }

  // Apps.
  const panelApps = new Map<string, GatewayPanelOAuthApp>();
  for (const [id, app] of Object.entries(v.apps ?? {})) {
    if (Object.hasOwn(t.oauthApps, id)) { t.issues.add('panel_id_conflict'); continue; }
    const g: GatewayPanelOAuthApp = { source: 'panel', provider: app.provider, label: app.label, authority: app.authority,
      clientId: app.clientId, secretRef: app.secretRef };
    t.oauthApps[id] = g;
    panelApps.set(id, g);
  }

  // Accounts.
  const taken = new Set(t.accounts.map((a) => a.id));
  let added = 0;
  for (const a of v.accounts ?? []) {
    if (a.id === 'icloud' || taken.has(a.id)) { t.issues.add('panel_id_conflict', AccountIdZ.safeParse(a.id).success ? { account: a.id } : {}); continue; }
    const app = panelApps.get(a.app);
    if (app === undefined) { t.issues.add('oauth_app_unknown', { account: a.id }); continue; }
    t.accounts.push(panelAccount(a, app, t.issues));
    taken.add(a.id);
    added++;
  }
  if (added > 0 && t.tagModel[PANEL_ACCOUNT_TAG] === undefined) t.tagModel[PANEL_ACCOUNT_TAG] = { description: null, policy: null };

  // S5a: accounts at other providers. An id already taken (a deployment account, a sign-in account) keeps its account.
  for (const a of v.providers?.accounts ?? []) {
    if (a.id === 'icloud' || taken.has(a.id)) { t.issues.add('panel_id_conflict', AccountIdZ.safeParse(a.id).success ? { account: a.id } : {}); continue; }
    t.accounts.push(providerAccount(a, t.publicHostname, t.issues));
    taken.add(a.id);
    if (t.tagModel[a.tag] === undefined) t.tagModel[a.tag] = { description: null, policy: null };
  }

  // Global policy: the panel's daily caps (minimum with the file's), and in declared mode its allowlist.
  let global = t.globalPolicy;
  if (v.policy !== null) {
    const parsed = parsePolicy({ outboundAllowlist: [...v.policy.outboundAllowlist], dailyCaps: { ...v.policy.dailyCaps } },
      () => t.issues.add('policy_invalid'));
    const caps: Partial<Record<QuotaAction, number>> = { ...global.dailyCaps };
    for (const a of QUOTA_ACTIONS) {
      const n = parsed.dailyCaps[a];
      if (n === undefined) continue;
      const prev = caps[a];
      caps[a] = prev === undefined ? n : Math.min(prev, n);
    }
    global = { ...global, dailyCaps: caps, readOnly: global.readOnly || parsed.readOnly };
    if (t.mode === 'declared') {
      const panelList = parsed.outboundAllowlist ?? [];
      const fileList = global.outboundAllowlist;
      global = { ...global,
        outboundAllowlist: fileList === null ? [...panelList] : fileList.filter((x) => panelList.includes(x)),
        outboundAllowlistInvalid: global.outboundAllowlistInvalid || parsed.outboundAllowlistInvalid };
    }
  }
  return global;
}

/**
 * Validates `literal` (the config file's default export) against `env` and `cfg` (= getConfig(env)) and builds the
 * model. Pure: no memo, no logging. Never throws (any internal failure gives the `config_invalid` model).
 */
export function buildGatewayConfig(literal: unknown, env: Env, cfg: Config): GatewayConfig {
  try {
    const panelRev = cfg.panel === null || cfg.panel === undefined ? null : cfg.panel.rev;
    const top = PyramidConfigZ.safeParse(literal);
    if (!top.success) return invalidModel(cfg.linkedTokenKeyStrong, panelRev);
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
      const ctx: DeclaredContext = { env, publicHostname: cfg.hostname, vocabulary: new Set(Object.keys(tagModel)), apps, invalidApps,
        icloudPanelPassword: cfg.icloudLogin !== null && cfg.icloudLogin !== undefined, issues };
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

    // The panel overlay (Run 2, S2): nothing without stored settings.
    if (cfg.panel !== null && cfg.panel !== undefined) {
      globalPolicy = overlayPanel(cfg.panel, { publicHostname: cfg.hostname, mode, accounts, oauthApps, tagModel, globalPolicy, issues });
    }

    return deepFreeze({
      version: 1, mode, tags: tagModel, global: { policy: globalPolicy, fanoutMaxAccounts }, oauthApps, accounts, legacy,
      linkedTokenKeyStrong: cfg.linkedTokenKeyStrong, panelRev, issues: issues.list,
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

/**
 * One model per Config OBJECT (the deployment Config and each settings overlay of it, src/core/config.ts withSettings),
 * reused only while the test override and the presence of every secret the literal names are unchanged. Keyed weakly, so
 * an overlay of an old revision is collected with its Config.
 */
const memo = new WeakMap<Config, { generation: number; names: readonly string[]; presence: string; model: GatewayConfig }>();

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
 * the request's settings overlay of it on /mcp (src/mcp/handler.ts), a parsed test Config in tests). Same memo and test
 * seam as getGatewayConfig. Never throws (outside the test seam's forced failure).
 *
 * S5a: one account's scoped Config (accountConfig) has no model of its own: it reads the model of the request it was made for,
 * so policies, caps and bindings come from one place.
 */
export function getGatewayConfigFor(env: Env, given: Config): GatewayConfig {
  const cfg = modelConfigOf(given);
  const override = isTestMode() ? gatewayOverride : null;
  if (override !== null && override.failWith !== null) throw override.failWith;
  try {
    const generation = overrideGeneration;
    const hit = memo.get(cfg);
    if (hit !== undefined && hit.generation === generation && hit.presence === presenceOf(env, hit.names)) return hit.model;
    const literal = override !== null ? override.literal : shippedConfig;
    const names = referencedSecretNames(literal);
    const model = buildGatewayConfig(literal, env, cfg);
    memo.set(cfg, { generation, names, presence: presenceOf(env, names), model });
    return model;
  } catch {
    return invalidModel(false);
  }
}
