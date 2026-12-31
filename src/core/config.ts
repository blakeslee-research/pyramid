// Configuration parsing (DESIGN §4). Fails closed: anything missing or malformed turns a feature off
// and records a ConfigProblem code. Values are never echoed anywhere; only codes are.
import { normalizeAddress } from './address';
import type { Env } from './env';
import { ID_PATTERNS } from './ids';
import { ICLOUD_PANEL_LOGIN, type DavServer, type PasswordOwner } from './provider-endpoints';
import { secretPresent, secretStrength } from './secrets';
import type { BasicsIdentity, BasicsSwitch, BasicsView } from '../settings/basics-doc';
import type { SettingsProblem, SettingsSnapshot, SettingsView } from '../settings/doc';
import type { ProviderAccount } from '../settings/provider-doc';

export type Family = 'mail.read' | 'mail.write' | 'mail.send' | 'calendar.read' | 'calendar.write' | 'contacts.read' | 'contacts.write'
  // Google and Microsoft mail accounts (Run 2, S2): no deployment variable; withSettings derives them from the panel's
  // accounts (kept as families so the tool listing order is unchanged).
  | 'm365.mail.read' | 'gmail.mail.read'
  // Accounts at other providers (S5a): no deployment variable either; withSettings derives them from the panel's `providers`
  // section. Each is on while an enabled provider account has that service; an op of one account is decided by its binding.
  | 'other.mail.read' | 'other.calendar.read' | 'other.contacts.read';
/** A REST mail provider family key (kept for the listing order and the tool groups). */
export type LinkedProvider = 'm365' | 'gmail';
export const LINKED_PROVIDERS: readonly LinkedProvider[] = Object.freeze(['m365', 'gmail'] as const);
/** The read family of each linked provider. */
export const LINKED_FAMILY: Readonly<Record<LinkedProvider, Family>> = Object.freeze({ m365: 'm365.mail.read', gmail: 'gmail.mail.read' });
export type MailboxRole = 'inbox' | 'sent' | 'drafts' | 'trash' | 'junk' | 'archive';
export type ConfigProblem = 'hostname_invalid' | 'mail_address_invalid' | 'imap_user_invalid' | 'dav_user_missing'
  | 'password_missing' | 'timezone_invalid' | 'allowlist_invalid' | 'extra_redirect_invalid' | 'ip_extra_invalid'
  | 'mailbox_overrides_invalid' | 'ratelimit_binding_missing' | 'setup_token_weak' | 'calendar_write_shared_invalid'
  | 'bridge_disabled_invalid'
  // An optional per-day cap (LIMIT_*_PER_DAY) set to something that is not a whole number in range: that cap is 0.
  | 'limit_send_per_day_invalid' | 'limit_drafts_per_day_invalid' | 'limit_mail_updates_per_day_invalid'
  | 'limit_mail_trash_per_day_invalid' | 'limit_calendar_writes_per_day_invalid' | 'limit_contact_writes_per_day_invalid'
  | 'limit_deletes_per_day_invalid'
  // LINKED_TOKEN_KEY (seals the stored refresh tokens and passwords) absent or weak while the panel declares a Google or
  // Microsoft account, an account at another provider, or the iCloud password (raised by withSettings).
  | 'linked_token_key_missing'
  // PANEL_SETTINGS set to something other than "on", "off" or empty: the stored settings still apply (as "on").
  | 'panel_settings_invalid';

/**
 * The deployment's legacy ceilings over the panel's lists (Run 2 decision D: until S5 the iCloud variables remain a
 * restricting layer). null = the variable is absent, so the panel list applies alone.
 *  - outboundAllowlist: OUTBOUND_ALLOWLIST present, even empty (= nobody); invalid = nobody.
 *  - writableSharedCalendars: CALENDAR_WRITE_SHARED present, even empty (= none): its valid entries.
 */
export interface LegacyCeilings {
  readonly outboundAllowlist: readonly string[] | null;
  readonly writableSharedCalendars: readonly string[] | null;
}

/** The panel settings a Config was overlaid with (withSettings). */
export interface PanelOverlay {
  readonly rev: number;
  readonly source: 'store' | 'unavailable';
  /** The validated sections: null = missing (deployment values), else validated or fail-closed. */
  readonly view: SettingsView;
  readonly problems: readonly SettingsProblem[];
}

/** Whose Config a scoped Config is (accountConfig): one account at another provider and the login that decides where its
 *  password goes. */
export interface AccountScope {
  readonly id: string;
  readonly login: PasswordOwner;
  /** The provider files its own Sent copy (the owner's setting), so Pyramid saves none. */
  readonly serverSavesSent: boolean;
}

export interface Config {
  hostname: string; origin: string; resource: string;     // 'mcp.example.com' | 'https://mcp.example.com' | origin + '/mcp'
  disabledByEnv: boolean;
  mail: { address: string; imapUser: string; smtpUser: string; domain: string } | null;
  dav: { user: string } | null;
  hasApplePassword: boolean;                // the Worker secret, or a password stored on the panel (icloudLogin)
  flags: Readonly<Record<Family, boolean>>; effective: Readonly<Record<Family, boolean>>;
  allowlist: ReadonlySet<string>;           // normalized lowercase; with a panel `policy` section: the panel list ∩ the legacy ceiling
  selfAddresses: ReadonlySet<string>;       // MAIL_ADDRESS, DAV_USERNAME, and — when MAIL_ADDRESS's domain is icloud.com, me.com
                                            // or mac.com — the same local part @icloud.com, @me.com and @mac.com
  calendarWriteShared: ReadonlySet<string>; // valid CalendarIds; with a panel `policy` section: the panel list ∩ the legacy ceiling
  timeZone: string;
  oauth: {
    mode: 'own' | 'cimd';
    redirectUris: readonly string[];        // ['https://claude.ai/api/mcp/auth_callback','https://claude.com/api/mcp/auth_callback', ...valid extra]
    cimdClientIds: readonly string[];       // ['https://claude.ai/oauth/mcp-oauth-client-metadata']
    accessTokenTtl: 900; refreshTokenTtl: 2_592_000; refreshTokenIdleTtl: 1_209_600;
  };
  ip: { enforce: boolean; cidrs: readonly string[] };   // ANTHROPIC_CIDRS + valid extras
  /** Optional per-UTC-day action caps: `null` = no cap (the action is only counted); a number = that cap (0 = none allowed). */
  limits: { sendPerDay: DailyCap; draftsPerDay: DailyCap; mailUpdatesPerDay: DailyCap; mailTrashPerDay: DailyCap;
            calendarWritesPerDay: DailyCap; contactWritesPerDay: DailyCap; deletesPerDay: DailyCap };
  imapMaxConnections: 1 | 2 | 3;
  mailboxOverrides: Readonly<Partial<Record<MailboxRole, string>>>;
  /** LINKED_TOKEN_KEY is set and strong (the SETUP_TOKEN rule): Google and Microsoft accounts need it. */
  linkedTokenKeyStrong: boolean;
  /** The deployment variables still limiting the panel's lists (see LegacyCeilings). */
  legacyCeilings: LegacyCeilings;
  /** null: no stored settings applied (parseConfig, an empty document, PANEL_SETTINGS=off); else what withSettings applied. */
  panel: PanelOverlay | null;
  /** S5a: where iCloud's password comes from. Not null: the owner stored one on the panel, and only that one is used (it
   *  wins over the Worker secret; when it cannot be opened iCloud is refused). null: the Worker secret, as before S5a. */
  readonly icloudLogin: PasswordOwner | null;
  /** S5a: not null only in a scoped Config (accountConfig): the provider account this Config stands for. */
  readonly account: AccountScope | null;
  /** S5b: not null only when iCloud's address and sign-in names come from the panel (applyBasics): the names in use. They then
   *  travel with every calendar and contacts request (icloudUserOf) and mark every cached iCloud value (R13). null: the config
   *  file's names, and always in a scoped Config. */
  readonly icloudIdentity: { readonly mailUser: string; readonly calendarUser: string } | null;
  /** S5b: what the config file says of each CAP_ switch (R12): 'on' = `true` (the panel may switch it off), 'off' = present and
   *  anything else (always wins), 'absent' (the panel decides; off with nothing stored). */
  readonly switchVars: Readonly<Record<BasicsSwitch, 'on' | 'off' | 'absent'>>;
  problems: readonly ConfigProblem[];
}

/** One optional per-day action cap: `null` = no cap configured; a number = that many per UTC day (0 = none allowed). */
export type DailyCap = number | null;

export interface DailyCapSetting { variable: keyof Env; max: number; problem: ConfigProblem }

/**
 * The optional per-day action caps: the variable that sets each one, the largest value it accepts, and the problem
 * an invalid value raises. None is set by default (no cap); the maxima are the ranges the caps always had.
 */
export const DAILY_CAP_SETTINGS: Readonly<Record<keyof Config['limits'], Readonly<DailyCapSetting>>> = Object.freeze({
  sendPerDay: Object.freeze({ variable: 'LIMIT_SEND_PER_DAY', max: 500, problem: 'limit_send_per_day_invalid' }),
  draftsPerDay: Object.freeze({ variable: 'LIMIT_DRAFTS_PER_DAY', max: 1000, problem: 'limit_drafts_per_day_invalid' }),
  mailUpdatesPerDay: Object.freeze({ variable: 'LIMIT_MAIL_UPDATES_PER_DAY', max: 5000, problem: 'limit_mail_updates_per_day_invalid' }),
  // Messages moved INTO the Trash role folder by mail_update (trash, or moveTo naming Trash): iCloud empties Trash
  // after about 30 days, so this can bound how much mail an agent can make disappear per day.
  mailTrashPerDay: Object.freeze({ variable: 'LIMIT_MAIL_TRASH_PER_DAY', max: 500, problem: 'limit_mail_trash_per_day_invalid' }),
  calendarWritesPerDay: Object.freeze({ variable: 'LIMIT_CALENDAR_WRITES_PER_DAY', max: 1000, problem: 'limit_calendar_writes_per_day_invalid' }),
  contactWritesPerDay: Object.freeze({ variable: 'LIMIT_CONTACT_WRITES_PER_DAY', max: 1000, problem: 'limit_contact_writes_per_day_invalid' }),
  deletesPerDay: Object.freeze({ variable: 'LIMIT_DELETES_PER_DAY', max: 100, problem: 'limit_deletes_per_day_invalid' }),
} satisfies Record<keyof Config['limits'], DailyCapSetting>);

export const FAMILIES: readonly Family[] = Object.freeze([
  'mail.read', 'mail.write', 'mail.send', 'calendar.read', 'calendar.write', 'contacts.read', 'contacts.write',
  'm365.mail.read', 'gmail.mail.read', 'other.mail.read', 'other.calendar.read', 'other.contacts.read',
] as const);

/** Each family's deployment switch; the panel's families (Google, Microsoft, other providers) have none (withSettings
 *  derives them). */
const FLAG_VARS: Readonly<Partial<Record<Family, keyof Env>>> = {
  'mail.read': 'CAP_MAIL_READ', 'mail.write': 'CAP_MAIL_WRITE', 'mail.send': 'CAP_MAIL_SEND',
  'calendar.read': 'CAP_CALENDAR_READ', 'calendar.write': 'CAP_CALENDAR_WRITE',
  'contacts.read': 'CAP_CONTACTS_READ', 'contacts.write': 'CAP_CONTACTS_WRITE',
};

/** An Entra ID GUID (tenant or application id). */
const GUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
/** Tenant-independent authorities: refused, so only an account of the owner's own work tenant can be linked. */
const SHARED_AUTHORITIES: ReadonlySet<string> = new Set(['common', 'organizations', 'consumers']);
/** A Google OAuth client ID ("Web application" type). */
const GOOGLE_CLIENT_ID_RE = /^[0-9]{1,30}-[a-z0-9]{1,64}\.apps\.googleusercontent\.com$/;

/**
 * The M365_TENANT_ID rule of parseConfig, for the typed config's OAuth apps (src/config/load.ts): `v` is already
 * lowercased, and is a GUID or a hostname, never one of the shared authorities.
 */
export function isValidM365Tenant(v: string): boolean {
  return !SHARED_AUTHORITIES.has(v) && (GUID_RE.test(v) || parseHostname(v) !== null);
}
/** The M365_CLIENT_ID rule of parseConfig: an application GUID. */
export function isValidM365ClientId(v: string): boolean {
  return GUID_RE.test(v);
}
/** The GMAIL_CLIENT_ID rule of parseConfig: a Google OAuth web client id. */
export function isValidGoogleClientId(v: string): boolean {
  return GOOGLE_CLIENT_ID_RE.test(v);
}

/** Same values as `ANTHROPIC_CIDRS` in auth/ip.ts (core must not import auth). */
const DEFAULT_CIDRS = ['160.79.104.0/21', '153.61.208.0/20'] as const;
const DEFAULT_REDIRECT_URIS = ['https://claude.ai/api/mcp/auth_callback', 'https://claude.com/api/mcp/auth_callback'] as const;
const CIMD_CLIENT_IDS = ['https://claude.ai/oauth/mcp-oauth-client-metadata'] as const;
export const MAILBOX_ROLES: ReadonlySet<string> = new Set<MailboxRole>(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive']);
const APPLE_MAIL_DOMAINS: ReadonlySet<string> = new Set(['icloud.com', 'me.com', 'mac.com']);

const TZ_RE = /^[A-Za-z][A-Za-z0-9_+-]*(\/[A-Za-z0-9_+-]+){0,2}$/;

/** true iff tz.length ≤ 64, matches the zone pattern, and Intl accepts it. */
export function isValidTimeZone(tz: string): boolean {
  if (typeof tz !== 'string' || tz.length > 64 || !TZ_RE.test(tz)) return false;
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

/**
 * PANEL_SETTINGS, the break-glass switch (Run 2): "off" (trimmed, any case) ignores the stored settings document
 * (deployment values only, no panel accounts), all but its mail filter, which keeps applying (src/settings/store.ts). Absent,
 * empty or "on" applies it; any other value applies it too and is
 * reported as `panel_settings_invalid`, so a typo never silently drops the panel's restrictions. Pure and cheap.
 */
export function parsePanelSettings(v: unknown): { off: boolean; invalid: boolean } {
  if (v === undefined || v === null) return { off: false, invalid: false };
  if (typeof v !== 'string') return { off: false, invalid: true };
  const t = v.trim().toLowerCase();
  if (t === 'off') return { off: true, invalid: false };
  return { off: false, invalid: t !== '' && t !== 'on' };
}

/**
 * BRIDGE_DISABLED, the hard kill switch (§2.5). It fails CLOSED like every other switch: the bridge runs only when
 * the value is absent, empty or `false` (trimmed, any case). `true` (trimmed, any case) disables it; any other value
 * (`1`, `yes`, `on`, a typo) disables it too and is reported as `bridge_disabled_invalid`. Used by app.ts before any
 * other parsing, so it must stay pure and cheap.
 */
export function parseBridgeDisabled(v: unknown): { disabled: boolean; invalid: boolean } {
  if (v === undefined || v === null) return { disabled: false, invalid: false };
  if (typeof v !== 'string') return { disabled: true, invalid: true };
  const t = v.trim().toLowerCase();
  if (t === '' || t === 'false') return { disabled: false, invalid: false };
  return { disabled: true, invalid: t !== 'true' };
}

/** Whether BRIDGE_DISABLED switches the bridge off (see parseBridgeDisabled). */
export function isBridgeDisabled(v: unknown): boolean {
  return parseBridgeDisabled(v).disabled;
}

/** Minimum SETUP_TOKEN length in UTF-16 units (§2.3). */
export const SETUP_TOKEN_MIN_LENGTH = 32;

export type SetupTokenStrength = 'absent' | 'weak' | 'strong';

/** The smallest period of `s` (prefix function): `s` repeats a block of that length. */
function smallestPeriod(s: readonly number[]): number {
  const pi = new Array<number>(s.length).fill(0);
  let k = 0;
  for (let i = 1; i < s.length; i++) {
    while (k > 0 && s[i] !== s[k]) k = pi[k - 1] ?? 0;
    if (s[i] === s[k]) k++;
    pi[i] = k;
  }
  return s.length - (pi[s.length - 1] ?? 0);
}

/**
 * SETUP_TOKEN strength (§2.3, review R-6). Strong iff it has at least 32 characters, at least 6 distinct
 * characters, no character filling half of it, is not a repetition of a shorter block, and does not mostly step
 * through a sequence (more than 2/3 of adjacent pairs ±1 apart, or more than 3/4 at most 1 apart: 'abcd…', '1234…',
 * 'aabbcc…'). Random tokens pass essentially always (no failure in 10^6 random 32-character hex or decimal tokens);
 * `openssl rand -base64 36` or `-hex 24` are the documented ways to make one. A weak token counts as NO token:
 * enrollment stays closed and `setup_token_weak` is reported. Classifies only; the value is never stored or echoed.
 */
export function setupTokenStrength(v: unknown): SetupTokenStrength {
  if (typeof v !== 'string' || v.length === 0) return 'absent';
  if (v.length < SETUP_TOKEN_MIN_LENGTH) return 'weak';
  const cps = Array.from(v, (c) => c.codePointAt(0) ?? 0);
  const n = cps.length;
  const counts = new Map<number, number>();
  for (const c of cps) counts.set(c, (counts.get(c) ?? 0) + 1);
  if (counts.size < 6) return 'weak';
  if (Math.max(...counts.values()) * 2 >= n) return 'weak';
  if (smallestPeriod(cps) * 2 <= n) return 'weak';
  let steps = 0;
  let flat = 0;
  for (let i = 1; i < n; i++) {
    const d = Math.abs((cps[i] ?? 0) - (cps[i - 1] ?? 0));
    if (d === 1) steps++;
    if (d <= 1) flat++;
  }
  if (steps * 3 > 2 * (n - 1) || flat * 4 > 3 * (n - 1)) return 'weak';
  return 'strong';
}

/** Trimmed value, or undefined when absent or empty. */
function opt(v: unknown): string | undefined {
  if (typeof v !== 'string') return undefined;
  const t = v.trim();
  return t.length === 0 ? undefined : t;
}

const HOST_LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
export const HOSTNAME_RE = new RegExp(`^${HOST_LABEL}(?:\\.${HOST_LABEL})+$`);

export function parseHostname(v: string | undefined): string | null {
  if (v === undefined || v.length > 253 || !HOSTNAME_RE.test(v)) return null;
  const tld = v.slice(v.lastIndexOf('.') + 1);
  if (/^\d+$/.test(tld)) return null; // not an IPv4 literal
  return v;
}

const LOCAL_PART_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$/;

function parseLimit(v: unknown, def: number, min: number, max: number): number {
  const s = opt(v);
  if (s === undefined || !/^[+-]?\d+$/.test(s)) return def;
  // Any integer, however long, is clamped ('-99999999999999' means "none", not the default).
  const n = Number(s);
  if (Number.isNaN(n)) return def;
  return Math.min(max, Math.max(min, n === 0 ? 0 : n));
}

/**
 * An optional per-day action cap (LIMIT_*_PER_DAY). Absent, or empty after trimming → null: no cap. A whole number of
 * ASCII decimal digits (surrounding whitespace ignored) from 0 to `max` → that cap (0 = none allowed). Anything else (a
 * sign, a fraction, a value above `max`, garbage) fails CLOSED: the cap is 0 and `invalid` is set, never "no cap". A
 * JSON number var (wrangler accepts unquoted values) is read through its decimal form; any other non-string is invalid.
 */
function parseDailyCap(v: unknown, max: number): { cap: DailyCap; invalid: boolean } {
  if (v === undefined || v === null) return { cap: null, invalid: false };
  const s = typeof v === 'string' ? v.trim() : typeof v === 'number' ? String(v) : null;
  if (s === '') return { cap: null, invalid: false };
  if (s === null || !/^\d+$/.test(s)) return { cap: 0, invalid: true };
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n > max) return { cap: 0, invalid: true };
  return { cap: n, invalid: false };
}

const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IPV4_RE = new RegExp(`^${OCTET}(?:\\.${OCTET}){3}$`);

function isIpv6(s: string): boolean {
  if (!/^[0-9a-fA-F:.]+$/.test(s) || s.length > 45) return false;
  const dbl = s.split('::');
  if (dbl.length > 2) return false;
  const parseGroups = (part: string): string[] | null => (part === '' ? [] : part.split(':'));
  const head = parseGroups(dbl[0] ?? '');
  const tail = dbl.length === 2 ? parseGroups(dbl[1] ?? '') : [];
  if (head === null || tail === null) return false;
  const groups = [...head, ...tail];
  let count = 0;
  for (let i = 0; i < groups.length; i++) {
    const g = groups[i] ?? '';
    const isLast = i === groups.length - 1;
    if (isLast && g.includes('.')) {
      if (!IPV4_RE.test(g)) return false;
      count += 2;
    } else {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return false;
      count += 1;
    }
  }
  return dbl.length === 2 ? count < 8 : count === 8;
}

/** Strict CIDR syntax check ('a.b.c.d/n' or 'ipv6/n'); a prefix length is required. */
export function isValidCidrSyntax(s: string): boolean {
  const slash = s.indexOf('/');
  if (slash < 0 || slash !== s.lastIndexOf('/')) return false;
  const addr = s.slice(0, slash);
  const len = s.slice(slash + 1);
  if (!/^(?:0|[1-9]\d{0,2})$/.test(len)) return false;
  const n = Number(len);
  if (IPV4_RE.test(addr)) return n <= 32;
  if (isIpv6(addr)) return n <= 128;
  return false;
}

function parseExtraRedirect(v: string): string | null {
  if (/[?#\s\\]/.test(v)) return null;
  if (!v.startsWith('https://claude.ai/') && !v.startsWith('https://claude.com/')) return null;
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' || u.port !== '' || u.username !== '' || u.password !== '' || u.search !== '' || u.hash !== '') return null;
  if (u.hostname !== 'claude.ai' && u.hostname !== 'claude.com') return null;
  // Exact, canonical form only (no dot segments, no re-encoding surprises).
  if (u.href !== v) return null;
  return v;
}

export function parseMailboxOverrides(v: string): Partial<Record<MailboxRole, string>> | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(v);
  } catch {
    return null;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
  const out: Partial<Record<MailboxRole, string>> = {};
  for (const [k, val] of Object.entries(parsed as Record<string, unknown>)) {
    if (!MAILBOX_ROLES.has(k)) return null;
    if (typeof val !== 'string' || val.length === 0 || val.length > 200 || /[\u0000-\u001f\u007f-\u009f]/.test(val)) return null;
    out[k as MailboxRole] = val;
  }
  return out;
}

/** iCloud's own families (the ones the Apple password decides), which are also the ones with a CAP_ variable. */
const ICLOUD_FAMILIES: readonly BasicsSwitch[] = ['mail.read', 'mail.write', 'mail.send', 'calendar.read', 'calendar.write', 'contacts.read', 'contacts.write'];

/** The three identity variables as the config file has them, trimmed; undefined: absent or empty. */
interface RawIdentity { readonly mail: string | undefined; readonly imap: string | undefined; readonly dav: string | undefined }
/** Parsed Config → its raw identity variables, for applyBasics (a switch change decides again which of them is a problem). */
const RAW_IDENTITY = new WeakMap<Config, RawIdentity>();

/**
 * THE ONE DERIVATION of iCloud's identity, for the config file (parseConfig) and the panel's values (applyBasics) alike:
 * `mail`, `dav`, the owner's own addresses, and the problems mail_address_invalid, imap_user_invalid, dav_user_missing and
 * password_missing, raised in this order.
 */
function deriveIdentity(raw: RawIdentity, aliases: readonly string[], flags: Readonly<Record<Family, boolean>>, hasApplePassword: boolean,
  problem: (p: ConfigProblem) => void): { mail: Config['mail']; dav: Config['dav']; selfAddresses: Set<string> } {
  const anyMail = flags['mail.read'] || flags['mail.write'] || flags['mail.send'];
  const anyDav = flags['calendar.read'] || flags['calendar.write'] || flags['contacts.read'] || flags['contacts.write'];

  // Mail identity.
  const mailAddress = raw.mail === undefined ? null : normalizeAddress(raw.mail);
  if ((raw.mail !== undefined && mailAddress === null) || (raw.mail === undefined && anyMail)) problem('mail_address_invalid');
  let mail: Config['mail'] = null;
  if (mailAddress !== null) {
    let imapUser: string | null;
    if (raw.imap === undefined) imapUser = mailAddress;
    else if (raw.imap.includes('@')) imapUser = normalizeAddress(raw.imap);
    else imapUser = LOCAL_PART_RE.test(raw.imap) ? raw.imap : null;
    if (imapUser === null) problem('imap_user_invalid');
    else mail = { address: mailAddress, imapUser, smtpUser: mailAddress, domain: mailAddress.slice(mailAddress.lastIndexOf('@') + 1) };
  }

  // DAV identity.
  const davUser = raw.dav === undefined ? null : normalizeAddress(raw.dav);
  const dav: Config['dav'] = davUser === null ? null : { user: davUser };
  if (dav === null && (anyDav || raw.dav !== undefined)) problem('dav_user_missing');
  if (!hasApplePassword && (anyMail || anyDav)) problem('password_missing');

  // Self addresses (never added to the allowlist).
  const selfAddresses = new Set<string>();
  if (mailAddress !== null) {
    selfAddresses.add(mailAddress);
    const at = mailAddress.lastIndexOf('@');
    const local = mailAddress.slice(0, at);
    if (APPLE_MAIL_DOMAINS.has(mailAddress.slice(at + 1))) {
      for (const d of APPLE_MAIL_DOMAINS) {
        const alias = normalizeAddress(`${local}@${d}`);
        if (alias !== null) selfAddresses.add(alias);
      }
    }
  }
  if (davUser !== null) selfAddresses.add(davUser);
  for (const a of aliases) selfAddresses.add(a);
  return { mail: mail === null ? null : Object.freeze(mail), dav: dav === null ? null : Object.freeze(dav), selfAddresses };
}

/** Effective families: the switch is on and iCloud can serve it (identity and password present). */
function deriveEffective(flags: Readonly<Record<Family, boolean>>, mail: Config['mail'], dav: Config['dav'], hasApplePassword: boolean): Record<Family, boolean> {
  const mailOk = mail !== null && hasApplePassword;
  const davOk = dav !== null && hasApplePassword;
  const effective = {} as Record<Family, boolean>;
  for (const f of FAMILIES) effective[f] = flags[f] && (f.startsWith('mail.') ? mailOk : davOk);
  return effective;
}

export function parseConfig(env: Env): Config {
  const problems: ConfigProblem[] = [];
  const problem = (p: ConfigProblem): void => { if (!problems.includes(p)) problems.push(p); };
  const e = env as unknown as Record<string, unknown>;

  const flags = {} as Record<Family, boolean>;
  for (const f of FAMILIES) {
    const variable = FLAG_VARS[f];
    flags[f] = variable !== undefined && e[variable] === 'true';
  }
  const switchVars = {} as Record<BasicsSwitch, 'on' | 'off' | 'absent'>;
  for (const f of ICLOUD_FAMILIES) {
    // Only an undefined variable is absent (legacyLayer in src/config/load.ts reads them the same way).
    const v = e[FLAG_VARS[f] ?? ''];
    switchVars[f] = v === undefined ? 'absent' : v === 'true' ? 'on' : 'off';
  }

  // Hostname.
  const hostname = parseHostname(opt(e.PUBLIC_HOSTNAME));
  if (hostname === null) problem('hostname_invalid');
  const origin = hostname === null ? '' : `https://${hostname}`;
  const resource = hostname === null ? '' : `${origin}/mcp`;

  // iCloud's identity (mail, DAV, self addresses) and the presence of its password.
  const rawIdentity: RawIdentity = { mail: opt(e.MAIL_ADDRESS), imap: opt(e.IMAP_USERNAME), dav: opt(e.DAV_USERNAME) };
  const hasApplePassword = secretPresent(env, 'APPLE_APP_PASSWORD');
  const { mail, dav, selfAddresses } = deriveIdentity(rawIdentity, [], flags, hasApplePassword, problem);

  // Secrets (strength only).
  if (secretStrength(env, 'SETUP_TOKEN') === 'weak') problem('setup_token_weak');

  // Hard kill switch (fails closed; an unrecognised value disables and is a problem).
  const bridgeDisabled = parseBridgeDisabled(e.BRIDGE_DISABLED);
  if (bridgeDisabled.invalid) problem('bridge_disabled_invalid');

  // Effective families.
  const effective = deriveEffective(flags, mail, dav, hasApplePassword);

  // Time zone.
  const rawTz = opt(e.OWNER_TIMEZONE);
  let timeZone = 'UTC';
  if (rawTz !== undefined) {
    if (isValidTimeZone(rawTz)) timeZone = rawTz;
    else problem('timezone_invalid');
  }

  // Outbound allowlist, an optional legacy ceiling since Run 2 S2: absent → [] (nobody; the panel's policy section sets the
  // list); present and empty → []; any invalid entry → [] + problem.
  const allowlist = new Set<string>();
  const rawAllow = e.OUTBOUND_ALLOWLIST;
  if (typeof rawAllow === 'string' && rawAllow.trim().length > 0) {
    const entries = rawAllow.split(',');
    const parsed: string[] = [];
    let ok = true;
    for (const entry of entries) {
      const a = normalizeAddress(entry);
      if (a === null) { ok = false; break; }
      parsed.push(a);
    }
    if (ok) for (const a of parsed) allowlist.add(a);
    else problem('allowlist_invalid');
  }

  // Writable shared calendars.
  const calendarWriteShared = new Set<string>();
  const rawShared = opt(e.CALENDAR_WRITE_SHARED);
  if (rawShared !== undefined) {
    for (const entry of rawShared.split(',')) {
      const id = entry.trim();
      if (id.length === 0) continue;
      if (ID_PATTERNS.calendar.test(id)) calendarWriteShared.add(id);
      else problem('calendar_write_shared_invalid');
    }
  }

  // OAuth.
  const mode: 'own' | 'cimd' = opt(e.OAUTH_CLIENT_MODE) === 'cimd' ? 'cimd' : 'own';
  const redirectUris: string[] = [...DEFAULT_REDIRECT_URIS];
  const rawExtra = opt(e.OAUTH_EXTRA_REDIRECT_URI);
  if (rawExtra !== undefined) {
    const extra = parseExtraRedirect(rawExtra);
    if (extra === null) problem('extra_redirect_invalid');
    else if (!redirectUris.includes(extra)) redirectUris.push(extra);
  }

  // IP allowlist.
  const enforce = e.IP_ALLOWLIST_MODE !== 'off';
  const cidrs: string[] = [...DEFAULT_CIDRS];
  const rawIpExtra = opt(e.IP_ALLOWLIST_EXTRA);
  if (rawIpExtra !== undefined) {
    for (const entry of rawIpExtra.split(',')) {
      const c = entry.trim().toLowerCase();
      if (c.length === 0) continue;
      if (isValidCidrSyntax(c)) { if (!cidrs.includes(c)) cidrs.push(c); }
      else problem('ip_extra_invalid');
    }
  }

  // Optional per-day action caps: absent or empty = no cap (null); invalid = 0 plus the variable's problem code.
  const limits = {} as Record<keyof Config['limits'], DailyCap>;
  for (const [field, s] of Object.entries(DAILY_CAP_SETTINGS) as [keyof Config['limits'], DailyCapSetting][]) {
    const r = parseDailyCap(e[s.variable], s.max);
    if (r.invalid) problem(s.problem);
    limits[field] = r.cap;
  }
  const imapMaxConnections = parseLimit(e.IMAP_MAX_CONNECTIONS, 2, 1, 3) as 1 | 2 | 3;

  // Mailbox overrides.
  let mailboxOverrides: Partial<Record<MailboxRole, string>> = {};
  const rawOverrides = opt(e.MAILBOX_OVERRIDES);
  if (rawOverrides !== undefined) {
    const parsed = parseMailboxOverrides(rawOverrides);
    if (parsed === null) problem('mailbox_overrides_invalid');
    else mailboxOverrides = parsed;
  }

  if (e.RL_MCP === undefined || e.RL_MCP === null || e.RL_AUTH === undefined || e.RL_AUTH === null) problem('ratelimit_binding_missing');

  // Google and Microsoft accounts are declared on the panel (withSettings); the deployment holds only the sealing key.
  const linkedTokenKeyStrong = secretStrength(env, 'LINKED_TOKEN_KEY') === 'strong';
  effective['m365.mail.read'] = false;
  effective['gmail.mail.read'] = false;
  effective['other.mail.read'] = false;
  effective['other.calendar.read'] = false;
  effective['other.contacts.read'] = false;
  if (parsePanelSettings(e.PANEL_SETTINGS).invalid) problem('panel_settings_invalid');

  // The legacy ceilings over the panel's lists (decision D). A variable that is PRESENT is a ceiling, even when empty
  // (present and empty = nobody, none), for both lists alike.
  const legacyCeilings: LegacyCeilings = Object.freeze({
    outboundAllowlist: typeof rawAllow === 'string' ? Object.freeze([...allowlist]) : null,
    writableSharedCalendars: typeof e.CALENDAR_WRITE_SHARED === 'string' ? Object.freeze([...calendarWriteShared]) : null,
  });

  const out: Config = Object.freeze({
    hostname: hostname ?? '', origin, resource,
    disabledByEnv: bridgeDisabled.disabled,
    mail, dav,
    hasApplePassword,
    flags: Object.freeze(flags), effective: Object.freeze(effective),
    allowlist, selfAddresses, calendarWriteShared, timeZone,
    oauth: Object.freeze({
      mode,
      redirectUris: Object.freeze(redirectUris),
      cimdClientIds: Object.freeze([...CIMD_CLIENT_IDS]),
      accessTokenTtl: 900 as const, refreshTokenTtl: 2_592_000 as const, refreshTokenIdleTtl: 1_209_600 as const,
    }),
    ip: Object.freeze({ enforce, cidrs: Object.freeze(cidrs) }),
    limits: Object.freeze(limits),
    imapMaxConnections,
    mailboxOverrides: Object.freeze(mailboxOverrides),
    linkedTokenKeyStrong,
    legacyCeilings,
    panel: null,
    icloudLogin: null,
    account: null,
    icloudIdentity: null,
    switchVars: Object.freeze(switchVars),
    problems: Object.freeze(problems),
  });
  RAW_IDENTITY.set(out, rawIdentity);
  return out;
}

export const CONFIG_VARS = [
  'PUBLIC_HOSTNAME', 'MAIL_ADDRESS', 'IMAP_USERNAME', 'DAV_USERNAME', 'OWNER_TIMEZONE', 'OUTBOUND_ALLOWLIST',
  'CALENDAR_WRITE_SHARED', 'CAP_MAIL_READ', 'CAP_MAIL_WRITE', 'CAP_MAIL_SEND', 'CAP_CALENDAR_READ', 'CAP_CALENDAR_WRITE',
  'CAP_CONTACTS_READ', 'CAP_CONTACTS_WRITE', 'OAUTH_CLIENT_MODE', 'OAUTH_EXTRA_REDIRECT_URI', 'IP_ALLOWLIST_MODE',
  'IP_ALLOWLIST_EXTRA', 'LIMIT_SEND_PER_DAY', 'LIMIT_DRAFTS_PER_DAY', 'LIMIT_MAIL_UPDATES_PER_DAY', 'LIMIT_MAIL_TRASH_PER_DAY',
  'LIMIT_CALENDAR_WRITES_PER_DAY', 'LIMIT_CONTACT_WRITES_PER_DAY', 'LIMIT_DELETES_PER_DAY', 'IMAP_MAX_CONNECTIONS',
  'MAILBOX_OVERRIDES', 'BRIDGE_DISABLED', 'PANEL_SETTINGS',
] as const;

/** The config file's variables by name, as the file has them; null: not set. CONFIG_VARS holds no secret. */
export function configVarsOf(env: Env): Readonly<Record<(typeof CONFIG_VARS)[number], string | null>> {
  const e = env as unknown as Record<string, unknown>;
  return Object.fromEntries(CONFIG_VARS.map((k) => [k, typeof e[k] === 'string' ? e[k] : null])) as Record<(typeof CONFIG_VARS)[number], string | null>;
}

/** Memo key: every var value plus secret presence (and SETUP_TOKEN strength) and rate-limit binding presence. No secret value. */
export function configKey(env: Env): string {
  const file = configVarsOf(env);
  const vars = CONFIG_VARS.map((k) => file[k]);
  const pw = secretPresent(env, 'APPLE_APP_PASSWORD');
  const st = secretStrength(env, 'SETUP_TOKEN');
  const linked = secretStrength(env, 'LINKED_TOKEN_KEY');
  return JSON.stringify([vars, pw, st, env.RL_MCP != null, env.RL_AUTH != null, linked]);
}

let memo: { key: string; cfg: Config } | null = null;

/** Memoized per isolate; re-parsed whenever any var value or secret presence changes. */
export function getConfig(env: Env): Config {
  const key = configKey(env);
  if (memo !== null && memo.key === key) return memo.cfg;
  const cfg = parseConfig(env);
  memo = { key, cfg };
  return cfg;
}

// ---------------------------------------------------------------------------------------------
// The panel settings overlay (Run 2, S2)

/** Overlaid Config → the deployment Config it was built from. */
const BASE_OF = new WeakMap<Config, Config>();
/** Deployment Config → (validated view → overlaid Config): one object per (cfg, revision), so the per-Config memos downstream
 *  (getGatewayConfigFor) keep working. A view object is reused by loadSettings for as long as the revision is. */
const OVERLAYS = new WeakMap<Config, WeakMap<SettingsView, { rev: number; source: string; problems: readonly SettingsProblem[]; cfg: Config }>>();

/** The deployment Config `cfg` was overlaid from (itself when it is not an overlay). */
export function baseConfigOf(cfg: Config): Config {
  const model = modelConfigOf(cfg);
  return BASE_OF.get(model) ?? model;
}

function viewIsEmpty(v: SettingsView): boolean {
  return v.apps === null && v.accounts === null && v.icloud === null && v.policy === null
    && (v.providers === null || v.providers === undefined) && (v.basics === null || v.basics === undefined);
}

// ---------------------------------------------------------------------------------------------
// The config file's values and the panel's (S5b)
//
// ONE IDEA: a panel value counts as if it stood in the config file. applyBasics gives the deployment Config that parseConfig would
// give for a file with those values, through the same derivation (deriveIdentity, deriveEffective), and withSettings starts from
// it. With no `basics` section it answers the very same object, so nothing that hangs on the Config moves.
// test/unit/core/basics-config.test.ts holds applyBasics equal to parseConfig.

/** The problems in the order parseConfig raises them. */
const PROBLEM_ORDER: readonly ConfigProblem[] = [
  'hostname_invalid', 'mail_address_invalid', 'imap_user_invalid', 'dav_user_missing', 'password_missing', 'setup_token_weak',
  'bridge_disabled_invalid', 'timezone_invalid', 'allowlist_invalid', 'calendar_write_shared_invalid', 'extra_redirect_invalid',
  'ip_extra_invalid', ...Object.values(DAILY_CAP_SETTINGS).map((s) => s.problem), 'mailbox_overrides_invalid',
  'ratelimit_binding_missing', 'panel_settings_invalid', 'linked_token_key_missing',
];
const IDENTITY_PROBLEMS: readonly ConfigProblem[] = ['mail_address_invalid', 'imap_user_invalid', 'dav_user_missing', 'password_missing'];

/** Deployment Config → (validated `basics` → the Config with those values): one object per pair, for the memos downstream. */
const WITH_BASICS = new WeakMap<Config, WeakMap<BasicsView, Config>>();

/**
 * The deployment Config `base` as if the config file held the panel's values `basics` (null: `base` ITSELF, the same object):
 *  - the seven switches (R12): a CAP_ variable that is present and not `true` is off whatever the panel says; else the panel's
 *    value, and where it has none, `base`'s. A `failClosed` section: all seven off (R14);
 *  - `mail`, `dav` and `selfAddresses` of the panel's identity, taken whole (its further addresses are own addresses too), and
 *    `icloudIdentity`; without one, `base`'s;
 *  - `timeZone`, `mailboxOverrides` ({}: no override at all) and `imapMaxConnections`, each where the panel has a value;
 *  - `effective` and `problems` judged again from the result, in parseConfig's order.
 * Memoized per pair; baseConfigOf leads back to `base`. Pure; never throws for a validated view.
 */
export function applyBasics(base: Config, basics: BasicsView | null | undefined): Config {
  if (basics === null || basics === undefined) return base;
  let per = WITH_BASICS.get(base);
  if (per === undefined) {
    per = new WeakMap();
    WITH_BASICS.set(base, per);
  }
  const hit = per.get(basics);
  if (hit !== undefined) return hit;

  const flags = { ...base.flags } as Record<Family, boolean>;
  for (const f of ICLOUD_FAMILIES) {
    const wanted = Object.hasOwn(basics.switches, f) ? basics.switches[f] : undefined;
    if (basics.failClosed) flags[f] = false;
    else if (wanted !== undefined) flags[f] = wanted === true && base.switchVars[f] !== 'off';
  }

  let problems = [...base.problems];
  const drop = (gone: readonly ConfigProblem[]): void => { problems = problems.filter((p) => !gone.includes(p)); };
  const id = basics.icloud;
  let { mail, dav, selfAddresses } = base;
  const raw: RawIdentity | undefined = id !== null
    ? { mail: id.address, imap: id.mailUser ?? undefined, dav: id.calendarUser ?? id.address }
    : RAW_IDENTITY.get(base);
  // A Config that parseConfig did not make (a copy with other values) and no panel identity: its identity stays as it is.
  if (raw !== undefined) {
    drop(IDENTITY_PROBLEMS);
    ({ mail, dav, selfAddresses } = deriveIdentity(raw, id?.aliases ?? [], flags, base.hasApplePassword, (p) => { problems.push(p); }));
  }
  if (basics.timeZone !== null) drop(['timezone_invalid']);
  if (basics.folders !== null) drop(['mailbox_overrides_invalid']);
  problems.sort((a, b) => PROBLEM_ORDER.indexOf(a) - PROBLEM_ORDER.indexOf(b));

  const out: Config = Object.freeze({
    ...base,
    mail, dav, selfAddresses,
    flags: Object.freeze(flags), effective: Object.freeze(deriveEffective(flags, mail, dav, base.hasApplePassword)),
    timeZone: basics.timeZone ?? base.timeZone,
    mailboxOverrides: basics.folders === null ? base.mailboxOverrides : Object.freeze({ ...basics.folders }),
    imapMaxConnections: basics.connections ?? base.imapMaxConnections,
    icloudIdentity: id !== null && mail !== null && dav !== null
      ? Object.freeze({ mailUser: mail.imapUser, calendarUser: dav.user }) : base.icloudIdentity,
    problems: Object.freeze(problems),
  });
  BASE_OF.set(out, base);
  per.set(basics, out);
  return out;
}

/** What the config file says, in the panel's terms: what applies where the panel has no value, and what `Move these settings to
 *  the panel` copies. `icloud` is null when the file has no valid address or no valid sign-in name for calendars and contacts;
 *  a name equal to the address is null in it. */
export interface FileBasics {
  readonly icloud: Readonly<BasicsIdentity> | null;
  /** {}: every role is found by itself. */
  readonly folders: Readonly<Partial<Record<MailboxRole, string>>>;
  readonly connections: 1 | 2 | 3;
  readonly timeZone: string;
  /** On only where the CAP_ variable is `true`. */
  readonly switches: Readonly<Record<BasicsSwitch, boolean>>;
}

/** The config file's values behind `cfg` (an overlay, or a Config with the panel's values, is taken back to its deployment
 *  Config first). Pure. */
export function fileBasicsOf(cfg: Config): FileBasics {
  const base = baseConfigOf(cfg);
  const { mail, dav } = base;
  const switches = {} as Record<BasicsSwitch, boolean>;
  for (const f of ICLOUD_FAMILIES) switches[f] = base.flags[f] === true;
  return Object.freeze({
    icloud: mail === null || dav === null ? null : Object.freeze({
      address: mail.address,
      mailUser: mail.imapUser === mail.address ? null : mail.imapUser,
      calendarUser: dav.user === mail.address ? null : dav.user,
      aliases: [],
    }),
    folders: base.mailboxOverrides, connections: base.imapMaxConnections, timeZone: base.timeZone, switches: Object.freeze(switches),
  });
}

/**
 * iCloud's sign-in name for calendars and contacts when it comes from the panel, else undefined (callers then set no property at
 * all, so requests and cached values keep their shape). The egress is built before the settings are read and knows only the config
 * file's name, so this one travels with each request (DavHttpRequest.icloudUser). Always undefined in a scoped Config.
 */
export function icloudUserOf(cfg: Config): string | undefined {
  return (cfg.account ?? null) === null ? cfg.icloudIdentity?.calendarUser : undefined;
}

/**
 * `cfg` with the stored settings `snap` applied (once per request, src/mcp/handler.ts). Overlaying an overlay starts from
 * its deployment Config. Returns the deployment Config ITSELF (the very same object) when nothing applies: PANEL_SETTINGS
 * off, or no section present (rev 0 with an empty document, or a document without the six sections). Otherwise a new
 * frozen Config (memoized per deployment Config and view) with:
 *  - `panel`: the revision, source, validated view and problems;
 *  - S5b: with a `basics` section: everything below starts from applyBasics(deployment Config, basics), so the panel's identity,
 *    folder names, connections, time zone and switches count as if the config file held them;
 *  - with a `policy` section: `allowlist` = the panel's global list ∩ legacyCeilings.outboundAllowlist (when not null) and
 *    `calendarWriteShared` = the panel's calendars ∩ legacyCeilings.writableSharedCalendars (when not null);
 *  - the two REST mail families: on iff an enabled panel account uses an app of that provider, LINKED_TOKEN_KEY is strong
 *    and CAP_MAIL_READ is on (the deployment mail switches stay ceilings for every mail account);
 *  - S5a: the three `other.*` families: on iff an enabled provider account has that service, LINKED_TOKEN_KEY is strong and
 *    the category's CAP_*_READ is on;
 *  - S5a: `icloudLogin` when the owner stored the iCloud password on the panel (then hasApplePassword is true and iCloud's
 *    families are judged again); an unreadable `providers` section says "none stored", so the Worker secret is used;
 *  - `linked_token_key_missing` when a panel account or the panel's iCloud password exists without a strong LINKED_TOKEN_KEY.
 * Accounts, apps, iCloud switches and daily caps reach the gateway model through `panel` (buildGatewayConfig). Never throws.
 */
export function withSettings(cfg: Config, snap: SettingsSnapshot): Config {
  const base = baseConfigOf(cfg);
  if (snap.source === 'off') return base;
  const view = snap.view;
  if (view === null || typeof view !== 'object' || viewIsEmpty(view)) return base;
  let perBase = OVERLAYS.get(base);
  if (perBase === undefined) {
    perBase = new WeakMap();
    OVERLAYS.set(base, perBase);
  }
  const hit = perBase.get(view);
  if (hit !== undefined && hit.rev === snap.rev && hit.source === snap.source && hit.problems === snap.problems) return hit.cfg;

  // S5b: the panel's basic settings count as if they stood in the config file; without any this is `base` itself.
  const start = applyBasics(base, view.basics);
  let allowlist = start.allowlist;
  let calendarWriteShared = start.calendarWriteShared;
  const policy = view.policy;
  if (policy !== null) {
    const ceiling = start.legacyCeilings.outboundAllowlist;
    const list = new Set<string>();
    for (const a of policy.outboundAllowlist) if (ceiling === null || ceiling.includes(a)) list.add(a);
    allowlist = list;
    const calCeiling = start.legacyCeilings.writableSharedCalendars;
    const cals = new Set<string>();
    for (const id of policy.writableSharedCalendars) if (calCeiling === null || calCeiling.includes(id)) cals.add(id);
    calendarWriteShared = cals;
  }

  const flags = { ...start.flags } as Record<Family, boolean>;
  const effective = { ...start.effective } as Record<Family, boolean>;
  const accounts = view.accounts ?? [];
  const apps = view.apps ?? {};
  const uses = (provider: 'microsoft' | 'google'): boolean => accounts.some((a) =>
    a.enabled === true && Object.hasOwn(apps, a.app) && apps[a.app]?.provider === provider);
  for (const [family, provider] of [['m365.mail.read', 'microsoft'], ['gmail.mail.read', 'google']] as const) {
    const any = uses(provider);
    flags[family] = any;
    effective[family] = any && start.linkedTokenKeyStrong && start.flags['mail.read'] === true;
  }
  const providers = view.providers ?? null;
  const others = providers?.accounts ?? [];
  for (const [family, service, ceiling] of [['other.mail.read', 'mail', 'mail.read'], ['other.calendar.read', 'calendar', 'calendar.read'],
    ['other.contacts.read', 'contacts', 'contacts.read']] as const) {
    const any = others.some((a) => a.enabled === true && a[service] !== null);
    flags[family] = any;
    effective[family] = any && start.linkedTokenKeyStrong && start.flags[ceiling] === true;
  }
  const icloudLogin = providers !== null && providers.icloudPassword === true ? ICLOUD_PANEL_LOGIN : null;
  let problems = [...start.problems];
  if (icloudLogin !== null && !start.hasApplePassword) {
    // The rule of parseConfig with a password present: iCloud works without the Worker secret.
    for (const f of ICLOUD_FAMILIES) effective[f] = start.flags[f] && (f.startsWith('mail.') ? start.mail !== null : start.dav !== null);
    problems = problems.filter((p) => p !== 'password_missing');
  }
  const sealed = accounts.length > 0 || others.length > 0 || icloudLogin !== null;
  if (sealed && !start.linkedTokenKeyStrong && !problems.includes('linked_token_key_missing')) problems.push('linked_token_key_missing');

  const source: 'store' | 'unavailable' = snap.source === 'store' ? 'store' : 'unavailable';
  const out: Config = Object.freeze({
    ...start,
    hasApplePassword: start.hasApplePassword || icloudLogin !== null,
    flags: Object.freeze(flags), effective: Object.freeze(effective),
    allowlist, calendarWriteShared, icloudLogin,
    panel: Object.freeze({ rev: snap.rev, source, view, problems: Object.freeze([...snap.problems]) }),
    problems: Object.freeze(problems),
  });
  BASE_OF.set(out, base);
  perBase.set(view, { rev: snap.rev, source: snap.source, problems: snap.problems, cfg: out });
  return out;
}

// ---------------------------------------------------------------------------------------------
// One Config per account (S5a)
//
// The category code (mail, calendar, contacts) reads its identity and credential from ONE Config: `mail`, `dav`,
// `selfAddresses`, `calendarWriteShared`, `mailboxOverrides`, `effective`. For an account at another provider it is handed a
// SCOPED Config, in which exactly these are the account's; everything about the deployment (host name, time zone, OAuth) is
// the request's. The gateway model (accounts, policies, caps) is one per request: getGatewayConfigFor reads a scoped Config's
// model through modelConfigOf. For `icloud` there is no scoped Config: accountConfig answers the request's Config ITSELF.

/** Scoped Config → the request's Config it was made from. */
const MODEL_OF = new WeakMap<Config, Config>();
/** Request Config → account id → its scoped Config (null: no such provider account). */
const SCOPED = new WeakMap<Config, Map<string, Config | null>>();

/** The Config the gateway model is built from: the request's Config of a scoped one, else `cfg` itself. */
export function modelConfigOf(cfg: Config): Config {
  return MODEL_OF.get(cfg) ?? cfg;
}

/** The login a call under `cfg` signs in with: the scoped account's, else the panel's iCloud password, else undefined (the
 *  Worker secret APPLE_APP_PASSWORD: callers then set no `login` property at all, so today's requests keep their shape). */
export function passwordLoginOf(cfg: Config): PasswordOwner | undefined {
  return cfg.account?.login ?? cfg.icloudLogin ?? undefined;
}

/** The addresses that are this account's own: its address, its aliases, and the user name when it is an address. */
function ownAddresses(a: ProviderAccount): ReadonlySet<string> {
  const out = new Set<string>();
  for (const v of [a.address, ...a.aliases, a.user]) {
    const n = typeof v === 'string' ? normalizeAddress(v) : null;
    if (n !== null) out.add(n);
  }
  return out;
}

/**
 * The login object of a provider account: providerOwner of src/settings/provider-doc.ts, written here once more because this
 * module may not import that one as a value (it loads the config schema, which loads this module). test/unit/core/config.test.ts
 * holds the two equal; were they ever to differ, the stored password would not open and the account would be refused.
 */
function loginOf(a: ProviderAccount): PasswordOwner {
  const dav = (d: { readonly root: string; readonly hosts: readonly string[] } | null): DavServer | null =>
    (d === null ? null : Object.freeze({ root: d.root, hosts: Object.freeze([...d.hosts]) }));
  return Object.freeze({
    account: a.id,
    endpoints: Object.freeze({
      kind: a.kind, user: a.user, smtpUser: a.smtpUser,
      mail: a.mail === null ? null : Object.freeze({ imapHost: a.mail.imapHost, smtpHost: a.mail.smtpHost, smtpPort: a.mail.smtpPort }),
      calendar: dav(a.calendar), contacts: dav(a.contacts),
    }),
  });
}

function scopedConfig(model: Config, a: ProviderAccount): Config {
  const login = loginOf(a);
  const address = a.address === null || a.address === undefined ? null : normalizeAddress(a.address);
  // `mail` is set whenever the account has an address, mail service or not: a calendar event's organizer is mail.address.
  const mail = address === null ? null
    : Object.freeze({ address, imapUser: a.user, smtpUser: a.smtpUser ?? a.user, domain: address.slice(address.lastIndexOf('@') + 1) });
  const on = (family: Family, op: boolean, ceiling: Family | null): boolean =>
    a.enabled === true && op === true && model.effective[family] === true && (ceiling === null || model.flags[ceiling] === true);
  const effective = {} as Record<Family, boolean>;
  for (const f of FAMILIES) effective[f] = false;
  if (a.mail !== null) {
    effective['mail.read'] = on('other.mail.read', a.mail.ops.read, null);
    effective['mail.write'] = on('other.mail.read', a.mail.ops.write, 'mail.write');
    effective['mail.send'] = on('other.mail.read', a.mail.ops.send, 'mail.send');
  }
  if (a.calendar !== null) {
    effective['calendar.read'] = on('other.calendar.read', a.calendar.ops.read, null);
    effective['calendar.write'] = on('other.calendar.read', a.calendar.ops.write, 'calendar.write');
  }
  if (a.contacts !== null) {
    effective['contacts.read'] = on('other.contacts.read', a.contacts.ops.read, null);
    effective['contacts.write'] = on('other.contacts.read', a.contacts.ops.write, 'contacts.write');
  }
  return Object.freeze({
    ...model,
    mail,
    dav: a.calendar !== null || a.contacts !== null ? Object.freeze({ user: a.user }) : null,
    hasApplePassword: false,
    effective: Object.freeze(effective),
    selfAddresses: ownAddresses(a),
    calendarWriteShared: new Set(a.calendar?.shared ?? []),
    imapMaxConnections: 2 as const,
    mailboxOverrides: Object.freeze({ ...(a.mail?.folders ?? {}) }),
    icloudLogin: null,
    icloudIdentity: null,
    account: Object.freeze({ id: a.id, login, serverSavesSent: a.mail?.serverSavesSent === true }),
  });
}

/**
 * The Config of `account` for the category code. `icloud` → the request's Config itself (the very same object as before S5a).
 * An account at another provider → its scoped Config (one object per request Config and account, so per-Config memos keep
 * working). Anything else (unknown, or a Google or Microsoft account, which has no password) → null. Never throws.
 */
export function accountConfig(cfg: Config, account: string): Config | null {
  const model = modelConfigOf(cfg);
  if (account === 'icloud') return model;
  let per = SCOPED.get(model);
  if (per === undefined) {
    per = new Map();
    SCOPED.set(model, per);
  }
  const hit = per.get(account);
  if (hit !== undefined) return hit;
  const def = model.panel?.view.providers?.accounts.find((a) => a.id === account);
  let out: Config | null = null;
  if (def !== undefined) {
    out = scopedConfig(model, def);
    MODEL_OF.set(out, model);
    per.set(account, out);
  }
  return out;
}
