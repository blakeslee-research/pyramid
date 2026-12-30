// The typed config file (GATEWAY-DESIGN §7.1, GATEWAY-CONTRACTS C§16): the shape the owner writes in
// src/config/pyramid.config.ts, the zod schemas the loader (src/config/load.ts) applies, the config issue vocabulary,
// and the runtime model the loader builds. The model lives ALONGSIDE today's `Config` (src/core/config.ts) and is not
// consumed before the policy phase (P2). Pure types, constants and zod schemas: no work at module load beyond them.
import { z } from 'zod';
import { DAILY_CAP_SETTINGS, isValidTimeZone, type Config } from '../core/config';
import { CATEGORY_IDS, type CategoryId, type ConnectorId, type ConnectorIdOf, type OAuthProvider, type OpClass,
  type SettingsOf } from './connectors';

export type { CategoryId, ConnectorId, OpClass } from './connectors';

// ---------------------------------------------------------------------------------------------
// Primitives

/** /^[a-z][a-z0-9-]{1,30}$/ (no '.', so global ids parse unambiguously). */
export type AccountId = string;
/** /^[a-z][a-z0-9-]{0,23}$/, declared in the config's `tags`. */
export type Tag = string;
/** /^[A-Z][A-Z0-9_]{2,63}$/, naming a Worker secret; see GATEWAY-DESIGN §7.4 and `checkSecretName` in load.ts. */
export type SecretName = string;

/** The daily quota actions and the config's legacy LIMIT_*_PER_DAY field each corresponds to (C§2.1). */
export const QUOTA_ACTIONS = ['send', 'drafts', 'mail-updates', 'mail-trash', 'calendar-writes', 'contact-writes', 'deletes'] as const;
export type QuotaAction = (typeof QUOTA_ACTIONS)[number];
export const QUOTA_LIMIT_FIELDS: Readonly<Record<QuotaAction, keyof Config['limits']>> = Object.freeze({
  send: 'sendPerDay', drafts: 'draftsPerDay', 'mail-updates': 'mailUpdatesPerDay', 'mail-trash': 'mailTrashPerDay',
  'calendar-writes': 'calendarWritesPerDay', 'contact-writes': 'contactWritesPerDay', deletes: 'deletesPerDay',
});
/** Each action's largest daily cap: today's DAILY_CAP_SETTINGS maxima (src/core/config.ts). */
export const QUOTA_MAX_DAILY: Readonly<Record<QuotaAction, number>> = Object.freeze({
  send: DAILY_CAP_SETTINGS.sendPerDay.max, drafts: DAILY_CAP_SETTINGS.draftsPerDay.max,
  'mail-updates': DAILY_CAP_SETTINGS.mailUpdatesPerDay.max, 'mail-trash': DAILY_CAP_SETTINGS.mailTrashPerDay.max,
  'calendar-writes': DAILY_CAP_SETTINGS.calendarWritesPerDay.max, 'contact-writes': DAILY_CAP_SETTINGS.contactWritesPerDay.max,
  deletes: DAILY_CAP_SETTINGS.deletesPerDay.max,
});

/** The fan-out account cap's range and default (GATEWAY-DESIGN §7.1). */
export const FANOUT_MIN = 1;
export const FANOUT_MAX = 12;
export const FANOUT_DEFAULT = 8;
/** At most this many tags on an account or binding. */
export const MAX_TAGS = 8;

// ---------------------------------------------------------------------------------------------
// The file's TypeScript shape (GATEWAY-DESIGN §7.1)

export interface PyramidConfig {
  version: 1;
  /** 'synthesize' (default): when `accounts` is empty, build accounts from today's env vars (§7.5). */
  legacyEnv?: 'synthesize' | 'off';
  global?: { policy?: PolicySpec; fanout?: { maxAccounts?: number /* 1..12, default 8 */ } };
  /** The tag vocabulary. Every tag used anywhere must be declared here; anything else is a config error. */
  tags: Readonly<Record<Tag, { description?: string; policy?: PolicySpec }>>;
  oauthApps?: Readonly<Record<string, OAuthAppSpec>>;
  accounts: readonly AccountSpec[];
}
export interface PolicySpec {
  readOnly?: boolean; draftOnly?: boolean;
  outboundAllowlist?: readonly string[];                    // exact addresses
  dailyCaps?: Partial<Record<QuotaAction, number>>;         // 0..QUOTA_MAX_DAILY of that action
}
export type OAuthAppSpec =
  | { provider: 'microsoft'; tenant: string /* GUID or verified domain; not common/organizations/consumers */;
      clientId: string; clientSecret: SecretName }
  | { provider: 'google'; clientId: string; clientSecret: SecretName };
export interface AccountSpec {
  id: AccountId;                                            // immutable identity (ids, counters, links, circuit)
  label: string;                                            // ≤ 60 chars, display only
  tags: readonly Tag[];                                     // 1..8, declared; apply to every service unless overridden
  address?: string;                                         // primary address (From, organizer, self)
  selfAliases?: readonly string[];                          // extra self addresses (never allowlisted)
  timeZone?: string;                                        // IANA; default OWNER_TIMEZONE
  policy?: PolicySpec;
  auth: { kind: 'password'; username: string; secret: SecretName }
      | { kind: 'oauth2'; app: string }
      | { kind: 'custom'; secrets: Readonly<Record<string /*slot*/, SecretName>> };
  services: Partial<{ [C in CategoryId]: Binding<C> }>;
}
export interface Binding<C extends CategoryId> {
  connector: ConnectorIdOf<C>;
  ops?: { read?: boolean; write?: boolean; send?: boolean };   // default: read only
  tags?: readonly Tag[];                                    // 1..8; REPLACES the account's tags for this service
  /** Password accounts only: per-service login. `smtpUsername` only on a mail connector that sends; default `username`. */
  auth?: { username?: string; smtpUsername?: string; secret?: SecretName };
  settings?: SettingsOf<ConnectorIdOf<C>>;
}

/** Identity at runtime; at type level it keeps the literal (`const T`) so typos in connector ids fail typecheck. */
export function defineConfig<const T extends PyramidConfig>(c: T): T {
  return c;
}

// ---------------------------------------------------------------------------------------------
// Zod schemas (C§16). The loader parses item by item (load.ts); these are the item schemas.

export const AccountIdZ = z.string().regex(/^[a-z][a-z0-9-]{1,30}$/);
export const TagZ = z.string().regex(/^[a-z][a-z0-9-]{0,23}$/);
export const TagsZ = z.array(TagZ).min(1).max(MAX_TAGS);
export const SecretNameZ = z.string().regex(/^[A-Z][A-Z0-9_]{2,63}$/);
const TimeZoneZ = z.string().max(64).refine(isValidTimeZone);

/**
 * A policy as one strict object (C§16). The loader does NOT reject a policy with this; it parses key by key with the
 * per-key schemas below so that a bad key fails closed on its own (load.ts `parsePolicy`).
 */
export const PolicySpecZ = z.object({
  readOnly: z.boolean().optional(), draftOnly: z.boolean().optional(),
  outboundAllowlist: z.array(z.string().max(254)).max(500).optional(),
  dailyCaps: z.partialRecord(z.enum(QUOTA_ACTIONS), z.number().int().min(0)).optional(),
}).strict();
export const PolicyFlagZ = z.boolean();
export const PolicyAllowlistZ = z.array(z.string().max(254)).max(500);
export const PolicyCapZ = z.number().int().min(0);

export const OAuthAppZ = z.discriminatedUnion('provider', [
  z.object({ provider: z.literal('microsoft'), tenant: z.string().max(253), clientId: z.string().max(64), clientSecret: z.string().max(64) }).strict(),
  z.object({ provider: z.literal('google'), clientId: z.string().max(200), clientSecret: z.string().max(64) }).strict(),
]);
export const AuthZ = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('password'), username: z.string().min(1).max(254), secret: z.string().max(64) }).strict(),
  z.object({ kind: z.literal('oauth2'), app: AccountIdZ }).strict(),
  z.object({ kind: z.literal('custom'), secrets: z.record(z.string().regex(/^[a-z][a-z0-9-]{1,30}$/), z.string().max(64)) }).strict(),
]);
/** `smtpUsername` has the `username` syntax; load.ts accepts it only on a binding whose connector can send (else config_invalid). */
export const BindingAuthZ = z.object({
  username: z.string().min(1).max(254), smtpUsername: z.string().min(1).max(254), secret: z.string().max(64),
}).partial().strict();
export const BindingZ = z.object({
  connector: z.string().regex(/^[a-z][a-z0-9-]{1,30}$/),
  ops: z.object({ read: z.boolean(), write: z.boolean(), send: z.boolean() }).partial().strict().optional(),
  tags: z.unknown().optional(),                     // TagsZ, checked separately (tags_invalid / tag_undeclared)
  auth: z.unknown().optional(),                     // BindingAuthZ, checked against the account's auth kind
  settings: z.unknown().optional(),                 // the connector's settings schema
}).strict();
export const AccountSpecZ = z.object({
  id: AccountIdZ, label: z.string().min(1).max(60), tags: z.unknown(),
  address: z.string().max(254).optional(), selfAliases: z.array(z.string().max(254)).max(20).optional(),
  timeZone: TimeZoneZ.optional(), policy: z.unknown().optional(), auth: z.unknown(),
  services: z.record(z.string(), z.unknown()),      // keys ∈ CATEGORY_IDS, each value parsed with BindingZ
}).strict();
export const PyramidConfigZ = z.object({
  version: z.literal(1),
  legacyEnv: z.enum(['synthesize', 'off']).optional(),
  global: z.object({ policy: z.unknown().optional(),
    fanout: z.object({ maxAccounts: z.unknown() }).partial().strict().optional() }).strict().optional(),   // maxAccounts: load.ts (fanout_cap_invalid)
  tags: z.record(TagZ, z.object({ description: z.string().max(200).optional(), policy: z.unknown().optional() }).strict()),
  oauthApps: z.record(z.string(), z.unknown()).optional(),
  accounts: z.array(z.unknown()).max(32),
}).strict();
export const CategoryIdZ = z.enum(CATEGORY_IDS);

// ---------------------------------------------------------------------------------------------
// Issues (GATEWAY-DESIGN §7.3, C§10). Never a configured value: only a code and the identifiers below.

export const CONFIG_ISSUE_CODES = [
  'config_invalid', 'account_id_invalid', 'account_id_duplicate', 'tag_undeclared', 'tags_invalid', 'connector_unknown',
  'connector_category_mismatch', 'connector_settings_invalid', 'host_invalid', 'host_forbidden', 'secret_name_invalid',
  'secret_missing', 'secret_reserved', 'oauth_app_invalid', 'oauth_app_unknown', 'auth_kind_mismatch', 'policy_invalid',
  'ops_unsupported', 'fanout_cap_invalid', 'legacy_env_restricting',
  // Run 2 (S2): a stored settings section that could not be applied (its fail-closed default applies; `variable` names the
  // section), the settings store unavailable (every managed section fails closed), and a panel account or app whose id
  // collides with one of the deployment's (the panel's is dropped).
  'settings_section_unreadable', 'settings_unavailable', 'panel_id_conflict',
] as const;
export type ConfigIssueCode = (typeof CONFIG_ISSUE_CODES)[number];
/** Codes that report and restrict but are not errors (`pnpm check:config` passes with them). */
export const INFORMATIONAL_ISSUE_CODES: ReadonlySet<ConfigIssueCode> = new Set<ConfigIssueCode>(['legacy_env_restricting']);

/**
 * One config issue. `account` is set only when the id itself is valid; `tag` only for a declared tag; `variable` is an
 * environment variable NAME. Named ConfigIssue so it never collides with `ConfigProblem` (src/core/config.ts).
 */
export interface ConfigIssue {
  readonly code: ConfigIssueCode;
  readonly account?: AccountId;
  readonly category?: CategoryId;
  readonly tag?: Tag;
  readonly variable?: string;
}

// ---------------------------------------------------------------------------------------------
// The runtime model (plain serializable data, frozen). Built by load.ts; consumed from the policy phase (P2).

/** A parsed policy level. Fails closed key by key (load.ts `parsePolicy`). */
export interface GatewayPolicy {
  readonly readOnly: boolean;
  readonly draftOnly: boolean;
  /** Normalized exact addresses; null when this level sets no allowlist. */
  readonly outboundAllowlist: readonly string[] | null;
  /** The allowlist was invalid: it is empty and mail drafts everything (as today's `allowlist_invalid`). */
  readonly outboundAllowlistInvalid: boolean;
  readonly dailyCaps: Readonly<Partial<Record<QuotaAction, number>>>;
}

export interface GatewayBinding {
  readonly category: CategoryId;
  readonly connector: ConnectorId;
  /** Effective tags: the binding's own, else the account's. */
  readonly tags: readonly Tag[];
  /** After `ops_unsupported`; the policy phase applies policies and the legacy layer on top. */
  readonly ops: Readonly<Record<OpClass, boolean>>;
  /** Password accounts: the effective login of this service (per-binding override, else the account's). */
  readonly username: string | null;
  /**
   * Password mail bindings whose connector sends: the SMTP AUTH name when it differs from the IMAP login; null = use
   * `username`. Synthesis always sets it to today's SMTP user (cfg.mail.smtpUser); null on every other binding.
   */
  readonly smtpUsername: string | null;
  /** The secret this binding authenticates with: the password secret, or the OAuth app's client secret. */
  readonly secret: SecretName | null;
  /** Parsed with the connector's settings schema. */
  readonly settings: Readonly<Record<string, unknown>>;
}

export type GatewayAuth =
  | { readonly kind: 'password'; readonly username: string; readonly secret: SecretName }
  | { readonly kind: 'oauth2'; readonly app: string }
  | { readonly kind: 'custom'; readonly secrets: Readonly<Record<string, SecretName>> };

export interface GatewayAccount {
  readonly id: AccountId;
  /** 'env': synthesized from the deployment or declared in the config file; 'panel': declared on the owner panel (Run 2). */
  readonly source: 'env' | 'panel';
  readonly label: string;
  readonly tags: readonly Tag[];
  readonly address: string | null;
  readonly selfAliases: readonly string[];
  readonly timeZone: string | null;
  readonly policy: GatewayPolicy;
  readonly auth: GatewayAuth;
  readonly services: Readonly<Partial<Record<CategoryId, GatewayBinding>>>;
}

/**
 * An OAuth app declared on the owner panel (Run 2, S2): its client secret is a sealed panel secret named `secretRef`
 * (`app:<appId>:<first 12 hex of sha256(clientId)>`), read only by the secrets broker for the egress. `authority`:
 * Microsoft common | organizations | consumers | a tenant GUID or domain; Google always 'google'.
 */
export interface GatewayPanelOAuthApp {
  readonly source: 'panel';
  readonly provider: OAuthProvider;
  readonly label: string;
  readonly authority: string;
  readonly clientId: string;
  readonly secretRef: string;
}
/** An OAuth app of the config file (its client secret a Worker secret NAME). */
export type GatewayFileOAuthApp =
  | { readonly provider: Extract<OAuthProvider, 'microsoft'>; readonly tenant: string; readonly clientId: string; readonly clientSecret: SecretName }
  | { readonly provider: Extract<OAuthProvider, 'google'>; readonly clientId: string; readonly clientSecret: SecretName };
export type GatewayOAuthApp = GatewayFileOAuthApp | GatewayPanelOAuthApp;

/** Whether `app` is a panel app (`source: 'panel'`). */
export function isPanelOAuthApp(app: GatewayOAuthApp | undefined | null): app is GatewayPanelOAuthApp {
  return app !== undefined && app !== null && (app as { source?: unknown }).source === 'panel';
}

/**
 * The legacy safety variables still present once accounts are declared (GATEWAY-DESIGN §7.6, SEC-102), as plain data
 * for the policy phase to fold into the meet as a most-restrictive layer. Absent in synthesis mode (synthesis already
 * reads them).
 */
export interface LegacyLayer {
  /** OUTBOUND_ALLOWLIST present (a string, even empty): intersect with the global list. Empty = nobody. */
  readonly outboundAllowlist: { readonly addresses: readonly string[]; readonly invalid: boolean } | null;
  /** LIMIT_*_PER_DAY present: an extra global-scope cap (invalid = 0). */
  readonly dailyCaps: Readonly<Partial<Record<QuotaAction, number>>>;
  /** CAP_MAIL_*, CAP_CALENDAR_*, CAP_CONTACTS_* present and not "true": that op off for every binding of the category. */
  readonly opsOff: readonly { readonly category: CategoryId; readonly op: OpClass }[];
  /** MAILBOX_OVERRIDES present (non-empty): the overrides (none when invalid) and whether they reached the icloud mail binding. */
  readonly mailboxOverrides: {
    readonly overrides: Readonly<Record<string, string>>; readonly invalid: boolean; readonly applied: boolean;
  } | null;
  /** Names of the variables above that are present and restricting (each also raised as `legacy_env_restricting`). */
  readonly restricting: readonly string[];
  /** Names of legacy variables still present that restrict nothing ("true" switches, non-safety variables). */
  readonly removable: readonly string[];
}

export interface GatewayConfig {
  readonly version: 1;
  /** 'synthesized': accounts built from today's env (§7.5); 'declared': from the file; 'invalid': no accounts at all. */
  readonly mode: 'synthesized' | 'declared' | 'invalid';
  /** The tag vocabulary: declared tags plus the tags synthesis uses. */
  readonly tags: Readonly<Record<Tag, { readonly description: string | null; readonly policy: GatewayPolicy | null }>>;
  readonly global: { readonly policy: GatewayPolicy; readonly fanoutMaxAccounts: number };
  readonly oauthApps: Readonly<Record<string, GatewayOAuthApp>>;
  readonly accounts: readonly GatewayAccount[];
  /** Declared mode only. */
  readonly legacy: LegacyLayer | null;
  /** LINKED_TOKEN_KEY is set and strong (Google and Microsoft accounts need it). */
  readonly linkedTokenKeyStrong: boolean;
  /** The settings revision overlaid (cfg.panel.rev), or null when no stored settings apply. */
  readonly panelRev: number | null;
  readonly issues: readonly ConfigIssue[];
}
