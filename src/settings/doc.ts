// The panel settings document (Run 2, deploy S2; GATEWAY-DESIGN §20.2, GATEWAY-CONTRACTS C§28 for its storage). One JSON
// document, revisioned by the Durable Object (`settings_revs`), in SECTIONS. Each section carries a `minReader`: the
// oldest code version that may apply it. This module holds the types, the zod schemas, the fail-closed defaults, the
// canonical JSON form and the change hash. Pure: no I/O, no clock, no work at module load beyond constants and schemas.
//
// THE SECTION RULE. A MISSING section means "not managed by the panel": the deployment values apply, as before S2. A
// PRESENT section that this code cannot apply (its `minReader` is above CODE_SETTINGS_VERSION, or it fails validation)
// gets its FAIL-CLOSED default and raises `settings_section_unreadable`:
//   apps, accounts   none
//   icloud           read-only (write and send off, read-only and draft-only on)
//   policy           allowlist nobody, every daily cap 0, no writable shared calendar
// Unknown sections are kept verbatim when a change is applied and ignored when the document is read. Later steps add
// sections and never add fields to these four.
//
// S3 adds the fifth section, `tools` (src/settings/tools-doc.ts): a MISSING tools section is the identity (the built-in
// tools as before); a present but unreadable one fails closed to every built-in hidden and no preset. Nothing in `Config`
// reads it: the tool layer reads `SettingsView.tools`.
//
// The mail-filter step adds the sixth, `mailFilter` (src/settings/mail-filter-doc.ts): a MISSING section filters nothing; a
// present but unreadable one, and settings that cannot be read, fail closed to `{state:'unreadable'}`, under which every
// call that reads or names stored mail is refused. Nothing in `Config` reads it: the mail layer reads
// `SettingsView.mailFilter`.
//
// S4 adds the seventh, `web` (src/settings/web-doc.ts): the owner's own tools that call other web services. A MISSING section
// means none; a present but unreadable one, and settings that cannot be read, mean none too; one bad entry is dropped alone.
//
// S5a adds the eighth, `providers` (src/settings/provider-doc.ts): accounts at other providers and the reference of iCloud's
// password when it was set on the panel. A MISSING section means neither; a present but unreadable one, and settings that
// cannot be read, mean neither too (iCloud then uses the Worker secret); one bad account is dropped alone.
//
// S5b adds the ninth, `basics` (src/settings/basics-doc.ts): the iCloud identity, folder names, connections, the time zone and the
// seven switches for every account. A MISSING section, and a member that is null, mean the config file's values; a present but
// unreadable one, and settings that cannot be read, switch all seven switches OFF: nothing is read, changed or sent.
//
// The document never contains a secret: an app names its sealed client secret, and a web tool its sealed key, by reference
// (`secretRef`, `keyRef`; S5a: an account its sealed password, `passwordRef`, and iCloud's, `icloudPassword.ref`), and the
// secret itself lives in the Durable Object's sealed-secret table, written only by
// src/settings/store.ts.
import { z } from 'zod';
import { normalizeAddress } from '../core/address';
import { sha256Hex } from '../core/crypto';
import { ID_PATTERNS } from '../core/ids';
import { AccountIdZ, QUOTA_ACTIONS, QUOTA_MAX_DAILY, type QuotaAction } from '../config/schema';
import { FAIL_CLOSED_BASICS, type BasicsItems, type BasicsView } from './basics-doc';
import { canonicalJson } from './canonical';
import {
  MAX_MAIL_FILTER_SECTION_BYTES, UNREADABLE_SECTION, type MailFilterItems, type MailFilterView, type UnreadableMailFilter,
} from './mail-filter-doc';
import { FAIL_CLOSED_PROVIDERS, MAX_PROVIDERS_SECTION_BYTES, type ProviderItems, type ProviderView } from './provider-doc';
import { FAIL_CLOSED_TOOLS, MAX_TOOLS_SECTION_BYTES, type ToolsItems, type ToolsView } from './tools-doc';
import { FAIL_CLOSED_WEB, MAX_WEB_SECTION_BYTES, type WebItems, type WebView } from './web-doc';

export { canonicalJson, utf8Bytes } from './canonical';
export type { BasicsIdentity, BasicsItems, BasicsSwitch, BasicsView } from './basics-doc';
export type { FilterPolicy, FilterRule, MailFilterItems, MailFilterView, ReadyMailFilter, UnreadableMailFilter } from './mail-filter-doc';
export type { BuiltinOverride, BuiltinToolName, CategoryToolName, JsonValue, PresetDef, ToolsItems, ToolsView } from './tools-doc';
export type { ProviderAccount, ProviderAccountDef, ProviderItems, ProviderView } from './provider-doc';
export type { WebArg, WebAuth, WebItems, WebTool, WebToolDef, WebView } from './web-doc';

export const DOC_VERSION = 1;
/** /^[a-z][a-z0-9-]{1,30}$/ */
export type AppId = string;
/** AccountIdZ; never 'icloud' in `accounts`. */
export type AccountId = string;
/** minReader: the oldest code version (S2 = 1) that may apply the section. */
export interface Sec<T> { minReader: number; items: T }
/** The sections this code knows: S2's four, S3's `tools`, the mail filter's `mailFilter`, S4's `web`, S5a's `providers` and S5b's
 *  `basics`. */
export type SectionName = 'apps' | 'accounts' | 'icloud' | 'policy' | 'tools' | 'mailFilter' | 'web' | 'providers' | 'basics';
/** The four sections S2 knows (the ones the config overlay reads; each has a SECTION_MIN_READER entry). */
export const SECTION_NAMES: readonly SectionName[] = Object.freeze(['apps', 'accounts', 'icloud', 'policy'] as const);
/** Every section this code knows: SECTION_NAMES, `tools`, `mailFilter`, `web`, `providers` and `basics`. */
export const ALL_SECTION_NAMES: readonly SectionName[] = Object.freeze(['apps', 'accounts', 'icloud', 'policy', 'tools', 'mailFilter', 'web', 'providers', 'basics'] as const);

export interface PanelDoc {
  v: 1;
  sections: {
    apps?: Sec<Record<AppId, PanelApp>>; accounts?: Sec<PanelAccount[]>; icloud?: Sec<AccountSwitches>; policy?: Sec<PanelPolicy>;
    tools?: Sec<ToolsItems>; mailFilter?: Sec<MailFilterItems>; web?: Sec<WebItems>; providers?: Sec<ProviderItems>;
    basics?: Sec<BasicsItems>;
  } & Record<string, unknown>;   // unknown sections are kept verbatim on apply and ignored on read
}
export type PanelProvider = 'google' | 'microsoft';
export interface PanelApp {
  provider: PanelProvider;
  /** 1..60 plain characters (display only). */
  label: string;
  /** 1..256 printable ASCII characters [!-~]. */
  clientId: string;
  /** Microsoft: 'common' | 'organizations' | 'consumers' | a tenant GUID or verified domain. Google: always 'google'. */
  authority: string;
  /** `app:<appId>:<first 12 hex of sha256(clientId)>` (secretRefOf). */
  secretRef: `app:${AppId}:${string}`;
}
export interface AccountSwitches { enabled: boolean; ops: { read: boolean; write: boolean; send: boolean }; readOnly: boolean; draftOnly: boolean }
export interface PanelAccount extends AccountSwitches {
  id: AccountId;
  /** 1..60 plain characters. */
  label: string;
  app: AppId;
  /** An address, used only to steer the provider's account picker; never an identity. */
  loginHint?: string;
  /** ≤ 200 normalized addresses; absent = no account-level list (the global list still applies). */
  outboundAllowlist?: string[];
  dailyCaps?: Partial<Record<QuotaAction, number>>;
}
export interface PanelPolicy {
  /** ≤ 200 normalized addresses: the global list, the ceiling over account lists. */
  outboundAllowlist: string[];
  dailyCaps: Partial<Record<QuotaAction, number>>;
  /** ≤ 100 calendar ids (the CALENDAR_WRITE_SHARED id form, `k1.…`). */
  writableSharedCalendars: string[];
}
/** The section versions S2 writes (the `tools` section's is TOOLS_MIN_READER in ./tools-doc, the `mailFilter` section's
 *  MAIL_FILTER_MIN_READER in ./mail-filter-doc, the `web` section's WEB_MIN_READER in ./web-doc, the `providers` section's
 *  PROVIDERS_MIN_READER in ./provider-doc and the `basics` section's BASICS_MIN_READER in ./basics-doc, all 1 forever). */
export const SECTION_MIN_READER = { apps: 1, accounts: 1, icloud: 1, policy: 1 } as const;
/** The settings version this code reads. */
export const CODE_SETTINGS_VERSION = 1;

// ---------------------------------------------------------------------------------------------
// Bounds

export const MAX_APPS = 16;
export const MAX_ACCOUNTS = 32;
export const MAX_ALLOWLIST = 200;
export const MAX_SHARED_CALENDARS = 100;
export const MAX_LABEL = 60;
/** settingsApply's document limit (C§28): UTF-8 bytes of the canonical JSON. */
export const MAX_DOC_BYTES = 1_048_576;
/** settingsApply's summary limit (C§28): UTF-16 code units. */
export const MAX_SUMMARY = 1_024;
const KIB = 1_024;
/**
 * S3: the section byte budgets, together MAX_DOC_BYTES. A group's size is the sum of the UTF-8 bytes of the canonical JSON
 * of each of its sections that is present (shell included). The planner checks them whenever an edit makes a group grow
 * (a shrinking edit is always allowed) and never on read, so no stored S2 document becomes unreadable; the `tools` budget
 * is also that section's structural bound on read (MAX_TOOLS_SECTION_BYTES), and so is the `mailFilter` budget
 * (MAX_MAIL_FILTER_SECTION_BYTES; S3 fix pass S-c: 64 KiB of what was the `web` group's 160 KiB, so `web` keeps 96 KiB and
 * the total stays MAX_DOC_BYTES). `web` is S4's section and `providers` S5a's (MAX_PROVIDERS_SECTION_BYTES).
 * S5b's `basics` (at most MAX_BASICS_SECTION_BYTES, 8 KiB) counts in the `settings` group, whose bytes stay as they were.
 */
export const SECTION_BUDGETS: readonly Readonly<{ group: 'settings' | 'tools' | 'web' | 'mailFilter' | 'providers'; sections: readonly string[]; bytes: number }>[] = Object.freeze([
  Object.freeze({ group: 'settings' as const, sections: Object.freeze(['apps', 'accounts', 'icloud', 'policy', 'basics']), bytes: 448 * KIB }),
  Object.freeze({ group: 'tools' as const, sections: Object.freeze(['tools']), bytes: MAX_TOOLS_SECTION_BYTES }),
  Object.freeze({ group: 'web' as const, sections: Object.freeze(['web']), bytes: MAX_WEB_SECTION_BYTES }),
  Object.freeze({ group: 'mailFilter' as const, sections: Object.freeze(['mailFilter']), bytes: MAX_MAIL_FILTER_SECTION_BYTES }),
  Object.freeze({ group: 'providers' as const, sections: Object.freeze(['providers']), bytes: MAX_PROVIDERS_SECTION_BYTES }),
]);
/** A panel-entered client secret: 8..512 printable ASCII characters. The one definition is src/core/secrets.ts's (with
 *  secretRefOf, the sealed-secret name); re-exported here for the planner and the panel. */
export { PANEL_SECRET_RE, secretRefOf } from '../core/secrets';
/** The account id the deployment's iCloud account always has; never a panel account id. */
export const ICLOUD_ACCOUNT = 'icloud';

// ---------------------------------------------------------------------------------------------
// Problems (never a value: a code and identifiers only)

export const SETTINGS_PROBLEM_CODES = [
  'settings_section_unreadable', 'settings_doc_invalid', 'settings_unavailable', 'settings_off', 'settings_too_large',
  'settings_no_change', 'edit_invalid', 'app_invalid', 'app_unknown', 'app_in_use', 'app_provider_changed', 'secret_invalid',
  'secret_required', 'account_invalid', 'account_unknown', 'account_duplicate', 'account_reserved', 'account_app_unknown',
  'too_many', 'policy_invalid', 'icloud_invalid', 'undo_unavailable',
  // S3, the tools section. They name the built-in (`tool`, its default name) or the preset (`preset`), and `field` an
  // argument key or a member; `reason` is a code. `preset_dropped`: a stored preset that no longer fits its base, dropped
  // on its own. `section_budget`: an edit that would grow a section group past its budget (SECTION_BUDGETS).
  'tool_invalid', 'tool_name_taken', 'tool_text_refused', 'preset_invalid', 'preset_unknown', 'preset_dropped', 'section_budget',
  // S3 fix pass (A-4, B-1): `tool_text_dropped{section:'tools', tool}`: a stored built-in override whose owner text the
  // screen refuses, or holding a name that is a member of Object.prototype, read without its text (the tool is listed with
  // its default name and description and keeps its hidden flag). A preset in that case is `preset_dropped`.
  'tool_text_dropped',
  // The mail filter's edits. `mail_filter_invalid{account?, field, reason?}`: `field` is the member of the edit that is wrong
  // ('account', 'rule', 'value', 'mode', 'category', 'on', 'dailyCalls', 'model', 'threshold'); `reason` is a code: for
  // 'value' a RuleValueRefusal of ./mail-filter-doc; for 'rule' 'shape' or 'duplicate'; for 'on' 'needs_category' (AI on
  // with no ticked category); for 'account' 'no_own_entry' (the account uses the defaults: mf.own first) or
  // 'has_own_entry'. `mail_filter_stale{account?}`: a removal whose digest is not that of the rule now at its index.
  // Too many rules or entries are `too_many{section:'mailFilter'}`. `account` is absent for the defaults ('*').
  'mail_filter_invalid', 'mail_filter_stale',
  // S4, the web section; `webTool` is the tool's id. `web_tool_invalid{webTool, field, reason}`: `field` is a WebField and
  // `reason` a WebReason of ./web-doc (`field` '' or 'id': the edit or its id; a taken name is `tool_name_taken{section:'web',
  // webTool, field:'name'}`, and so is a built-in's or preset's new name that a web tool has, with section 'tools').
  // `web_tool_unknown`: no such tool. `web_tool_dropped{webTool, field, reason}`: a stored entry this code cannot apply, left
  // out on its own, still stored (web.remove). `web_key_required{webTool}`: the tool sends a key and none is stored for this
  // host (a new tool, or a changed host). `web_key_invalid{webTool}`: the key given is not 8 to 2,048 printable characters
  // without a space, or was given for a tool that sends none. `web_limit_invalid`: web.global's daily limit.
  'web_tool_invalid', 'web_tool_unknown', 'web_tool_dropped', 'web_key_required', 'web_key_invalid', 'web_limit_invalid',
  // S5a, the providers section; `account` is the account's id. `provider_invalid{account?, field, reason}`: `field` is a
  // ProviderField and `reason` a ProviderReason of ./provider-doc (`field` 'id': the id itself; '': the edit or the account as a
  // whole). `provider_unknown`: no such account (or, for provider.update, one that was dropped). `provider_duplicate{account,
  // field, reason}`: 'id'/'id_taken' (another account has the id), 'user'/'same_mailbox' (another stored account signs in to the
  // same mailbox or server), 'user'/'own_icloud' (it is the deployment's own iCloud account).
  // `provider_account_dropped{account?, field, reason}`: a stored account this code cannot apply, left out on its own, still
  // stored (provider.put, provider.remove). `provider_password_required{account}`: a new account, or a changed server, port or
  // user name, without a password. `provider_password_invalid{account}`: the password given is not 4 to 256 characters without a
  // control character or an outer space (account 'icloud': the iCloud password).
  'provider_invalid', 'provider_unknown', 'provider_duplicate', 'provider_account_dropped', 'provider_password_required',
  'provider_password_invalid',
  // S5a: `sealing_key_missing`: the change holds a secret (an app's client secret, a web tool's key, an account's or iCloud's
  // password) and the deployment secret LINKED_TOKEN_KEY is missing or too weak, so it cannot be stored. Nothing was saved.
  'sealing_key_missing',
  // S5b, the basics section. `basics_invalid{field, reason}`: `field` is a BasicsField and `reason` a BasicsReason of
  // ./basics-doc (`field` '': the edit as a whole). `basics_dropped{field:'timeZone', reason:'zone_unknown'}`: the stored time
  // zone is not one this runtime knows, left out on its own (the config file's applies), still stored.
  'basics_invalid', 'basics_dropped',
  // S5b, a restore. `restore_invalid{section?, field, reason}`: the file as a whole, or a part of it, cannot be read or used
  // (codes of ./transfer; from the planner {field:'', reason:'model_invalid'}: no usable set of accounts comes of it). Whatever
  // a single edit refuses is refused with that edit's own code.
  'restore_invalid',
] as const;
export type SettingsProblemCode = (typeof SETTINGS_PROBLEM_CODES)[number];
export interface SettingsProblem {
  readonly code: SettingsProblemCode;
  readonly section?: SectionName;
  readonly account?: AccountId;
  readonly app?: AppId;
  /** S3: a built-in tool, by its default name. */
  readonly tool?: string;
  /** S3: a preset, by its name. */
  readonly preset?: string;
  /** S4: a web tool, by its id. */
  readonly webTool?: string;
  /** S3: an argument key or a member name (an identifier); S4: a WebField of ./web-doc. */
  readonly field?: string;
  /** S3: a refusal code (an OwnerTextRefusal of ./tools-doc, or presetProblem's; a mail-filter code); never text the owner typed. */
  readonly reason?: string;
}

// ---------------------------------------------------------------------------------------------
// The validated view and the per-request snapshot

/**
 * What the code applies, per section: null = the section is missing (the deployment values apply); otherwise the
 * validated section, or its fail-closed default when it was present but unreadable. Frozen.
 */
export interface SettingsView {
  readonly apps: Readonly<Record<AppId, Readonly<PanelApp>>> | null;
  readonly accounts: readonly Readonly<PanelAccount>[] | null;
  readonly icloud: Readonly<AccountSwitches> | null;
  readonly policy: Readonly<PanelPolicy> | null;
  /** S3: null = no tools section (the built-in tools as before); FAIL_CLOSED.tools when present but unreadable. */
  readonly tools: ToolsView | null;
  /**
   * The mail filter, in three states (it replaces S3's marker `mailFilterPresent`):
   *  - null: no filter. No document or no `mailFilter` section. Mail is handled exactly as before this section existed.
   *    PANEL_SETTINGS=off does not give null for a stored filter: the switch ignores every other section, never this one;
   *  - `{state:'ready', ...}`: the validated filter;
   *  - `{state:'unreadable', cause}`: a filter that cannot be applied, so every call that reads or names stored mail is
   *    refused. `cause:'section'`: the section, or the whole stored document, cannot be read by this code.
   *    `cause:'settings'`: the store did not answer, and the last known head is missing, older than SETTINGS_CACHE_TTL_MS or
   *    held the section.
   */
  readonly mailFilter: MailFilterView | null;
  /** S4: null = no web section, so no web tools; FAIL_CLOSED.web (no web tools, `failClosed`) when present but unreadable or
   *  when the store is unavailable. `tools` holds every valid tool, switched-off ones included. */
  readonly web: WebView | null;
  /**
   * S5a: null = no providers section (no such account; iCloud uses the Worker secret); FAIL_CLOSED.providers (the same, with
   * `failClosed`) when present but unreadable or when the store is unavailable. `accounts` holds every valid account,
   * switched-off ones included; `icloudPassword` says that ICLOUD_PANEL_LOGIN is iCloud's login.
   */
  readonly providers: ProviderView | null;
  /**
   * S5b: null = no basics section (the config file's values); FAIL_CLOSED.basics (all seven switches off, `failClosed`) when
   * present but unreadable or when the store is unavailable. A member that is null, and an absent switch, mean the file's value.
   * Applied by applyBasics (src/core/config.ts), which also lets a CAP_ variable that is present and not `true` win.
   */
  readonly basics: BasicsView | null;
}

/**
 * One request's settings (loadSettings in src/settings/store.ts).
 *  - `rev`: the head revision (-1 when off, or unavailable with nothing cached).
 *  - `doc`: the stored document AS STORED (sections verbatim, unknown and unreadable ones included), or null when nothing
 *    is stored (rev 0), the stored text is not a version-1 document, or the store is off/unavailable with nothing cached.
 *    Only planChange edits it; everything that APPLIES settings reads `view`.
 *  - `view`: the validated sections (see SettingsView).
 *  - `source`: 'store' (read now or reused by revision), 'off' (PANEL_SETTINGS=off: deployment values only, no panel
 *    accounts; `view` holds the stored mail filter and nothing else), 'unavailable' (the read failed: fail closed).
 *  - `at`: the head's time (0 when unknown).
 */
export interface SettingsSnapshot {
  rev: number; doc: PanelDoc | null; problems: readonly SettingsProblem[]; source: 'store' | 'off' | 'unavailable';
  view: SettingsView; at: number;
}

// ---------------------------------------------------------------------------------------------
// Defaults

export const EMPTY_VIEW: SettingsView = Object.freeze({
  apps: null, accounts: null, icloud: null, policy: null, tools: null, mailFilter: null, web: null, providers: null, basics: null,
});
/** A new account (and the plan's `account.add` defaults): everything on (owner decision). */
export const DEFAULT_SWITCHES: Readonly<AccountSwitches> = Object.freeze({
  enabled: true, ops: Object.freeze({ read: true, write: true, send: true }), readOnly: false, draftOnly: false,
});
function allCapsZero(): Partial<Record<QuotaAction, number>> {
  const caps: Partial<Record<QuotaAction, number>> = {};
  for (const a of QUOTA_ACTIONS) caps[a] = 0;
  return caps;
}
/** Each section's fail-closed default (the section rule above). */
export const FAIL_CLOSED: {
  readonly apps: Readonly<Record<AppId, Readonly<PanelApp>>>;
  readonly accounts: readonly Readonly<PanelAccount>[];
  readonly icloud: Readonly<AccountSwitches>;
  readonly policy: Readonly<PanelPolicy>;
  readonly tools: ToolsView;
  readonly mailFilter: UnreadableMailFilter;
  readonly web: WebView;
  readonly providers: ProviderView;
  readonly basics: BasicsView;
} = Object.freeze({
  apps: Object.freeze({}),
  accounts: Object.freeze([]) as readonly Readonly<PanelAccount>[],
  icloud: Object.freeze({ enabled: true, ops: Object.freeze({ read: true, write: false, send: false }), readOnly: true, draftOnly: true }),
  policy: Object.freeze({
    outboundAllowlist: Object.freeze([]) as unknown as string[], dailyCaps: Object.freeze(allCapsZero()),
    writableSharedCalendars: Object.freeze([]) as unknown as string[],
  }),
  tools: FAIL_CLOSED_TOOLS,
  mailFilter: UNREADABLE_SECTION,
  web: FAIL_CLOSED_WEB,
  providers: FAIL_CLOSED_PROVIDERS,
  basics: FAIL_CLOSED_BASICS,
});
/** Every section fail-closed: the view when the stored document cannot be read at all (what it holds is assumed present).
 *  An unavailable store has the same view but for the mail filter's cause (failClosedFor in ./validate). */
export const ALL_FAIL_CLOSED_VIEW: SettingsView = Object.freeze({
  apps: FAIL_CLOSED.apps, accounts: FAIL_CLOSED.accounts, icloud: FAIL_CLOSED.icloud, policy: FAIL_CLOSED.policy,
  tools: FAIL_CLOSED.tools, mailFilter: FAIL_CLOSED.mailFilter, web: FAIL_CLOSED.web, providers: FAIL_CLOSED.providers,
  basics: FAIL_CLOSED.basics,
});
/** The document with no section (what a first change starts from). */
export function emptyDoc(): PanelDoc {
  return { v: 1, sections: {} };
}

// ---------------------------------------------------------------------------------------------
// Field rules and zod schemas

/** What the Durable Object refuses in a summary (C§28), also refused in labels: controls, format characters (bidirectional
 *  controls, zero-width joiners), surrogates, line and paragraph separators. */
export const UNPRINTABLE_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;
const UNPRINTABLE_GLOBAL_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/gu;
const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DOMAIN_LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const DOMAIN_RE = new RegExp(`^${DOMAIN_LABEL}(?:\\.${DOMAIN_LABEL})+$`);
const SECRET_REF_RE = /^app:([a-z][a-z0-9-]{1,30}):([0-9a-f]{12})$/;

/** What a label may not contain: UNPRINTABLE_RE except the zero-width joiner, which emoji sequences need (summaries strip it). */
const LABEL_UNPRINTABLE_RE = /[\p{Cc}\p{Cs}\p{Zl}\p{Zp}]|(?!\u200D)\p{Cf}/u;

/** A plain label: 1..60 characters, no leading or trailing whitespace, no control, format (bar U+200D) or separator character. */
export function isPlainLabel(v: unknown): v is string {
  return typeof v === 'string' && v.length >= 1 && v.length <= MAX_LABEL && v.trim() === v && !LABEL_UNPRINTABLE_RE.test(v);
}
/** A Microsoft authority: common, organizations, consumers, a tenant GUID or a verified domain (lowercase, ≤ 253). */
export function isMicrosoftAuthority(v: unknown): v is string {
  if (typeof v !== 'string' || v.length > 253) return false;
  if (v === 'common' || v === 'organizations' || v === 'consumers') return true;
  if (GUID_RE.test(v)) return true;
  return DOMAIN_RE.test(v) && !/^\d+$/.test(v.slice(v.lastIndexOf('.') + 1));
}
/** A normalized address (normalizeAddress(v) === v). */
export function isNormalizedAddress(v: unknown): v is string {
  return typeof v === 'string' && v.length <= 254 && normalizeAddress(v) === v;
}

export const AppIdZ = z.string().regex(/^[a-z][a-z0-9-]{1,30}$/);
export const PanelAccountIdZ = AccountIdZ.refine((v) => v !== ICLOUD_ACCOUNT);
const LabelZ = z.string().refine(isPlainLabel);
const ClientIdZ = z.string().regex(/^[\x21-\x7e]{1,256}$/);
const AllowlistZ = z.array(z.string().refine(isNormalizedAddress)).max(MAX_ALLOWLIST)
  .refine((l) => new Set(l).size === l.length);
const CapsZ = z.partialRecord(z.enum(QUOTA_ACTIONS), z.number().int().min(0))
  .refine((caps) => Object.entries(caps).every(([a, n]) => n === undefined || n <= QUOTA_MAX_DAILY[a as QuotaAction]));
const OpsZ = z.object({ read: z.boolean(), write: z.boolean(), send: z.boolean() }).strict();
export const AccountSwitchesZ = z.object({ enabled: z.boolean(), ops: OpsZ, readOnly: z.boolean(), draftOnly: z.boolean() }).strict();
export const PanelAppZ = z.object({
  provider: z.enum(['google', 'microsoft']), label: LabelZ, clientId: ClientIdZ, authority: z.string().max(253),
  secretRef: z.string().regex(SECRET_REF_RE),
}).strict().refine((a) => (a.provider === 'google' ? a.authority === 'google' : isMicrosoftAuthority(a.authority)));
export const PanelAccountZ = z.object({
  id: PanelAccountIdZ, label: LabelZ, app: AppIdZ,
  enabled: z.boolean(), ops: OpsZ, readOnly: z.boolean(), draftOnly: z.boolean(),
  loginHint: z.string().refine(isNormalizedAddress).optional(),
  outboundAllowlist: AllowlistZ.optional(),
  dailyCaps: CapsZ.optional(),
}).strict();
export const PanelPolicyZ = z.object({
  outboundAllowlist: AllowlistZ,
  dailyCaps: CapsZ,
  writableSharedCalendars: z.array(z.string().max(1500).regex(ID_PATTERNS.calendar)).max(MAX_SHARED_CALENDARS)
    .refine((l) => new Set(l).size === l.length),
}).strict();
/** A section's wrapper: `minReader` a positive integer, `items` anything (checked by the section's own schema). */
export const SectionShellZ = z.object({ minReader: z.number().int().min(1).max(1_000_000), items: z.unknown() }).strict();

/** Whether `ref` has the secret-ref form and names `appId` (the hash part is checked where the client id is known). */
export function secretRefNames(ref: unknown, appId: string): boolean {
  if (typeof ref !== 'string') return false;
  const m = SECRET_REF_RE.exec(ref);
  return m !== null && m[1] === appId;
}

// ---------------------------------------------------------------------------------------------
// Canonical JSON and the change hash

// canonicalJson (sorted keys, no whitespace) and utf8Bytes are defined in ./canonical and re-exported above.

/**
 * The hash a change is confirmed under (the passkey step-up is bound to it): sha256 hex of the canonical JSON of the base
 * revision, the next document and, per secret written, a digest of that secret (secretDigest), so a confirmed hash also
 * pins which secret value is stored. Never the secret itself.
 */
export async function changeHash(base: number, next: PanelDoc, secretDigests: Readonly<Record<string, string>>): Promise<string> {
  return sha256Hex(`pyramid-settings-change-v1\n${canonicalJson({ base, next, secrets: secretDigests })}`);
}

/** The digest of one panel-entered secret, for changeHash. */
export async function secretDigest(plain: string): Promise<string> {
  return sha256Hex(`pyramid-settings-secret-v1\n${plain}`);
}

// ---------------------------------------------------------------------------------------------
// Owner-typed text in summaries

/**
 * `s` made acceptable to settingsApply's summary rule (C§28): every character UNPRINTABLE_RE matches is removed (zero-width
 * joiners inside emoji included), whitespace runs become one space, and the result is cut to `max` UTF-16 code units
 * without splitting a surrogate pair. Never empty: an empty result is replaced by `fallback`.
 */
export function plainText(s: string, max: number = MAX_SUMMARY, fallback = '-'): string {
  let t = String(s).replace(UNPRINTABLE_GLOBAL_RE, '').replace(/\s+/g, ' ').trim();
  if (t.length > max) {
    t = t.slice(0, max);
    const last = t.charCodeAt(t.length - 1);
    if (last >= 0xd800 && last <= 0xdbff) t = t.slice(0, -1);
  }
  return t.length === 0 ? fallback.slice(0, max) : t;
}
