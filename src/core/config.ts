// Configuration parsing (DESIGN §4). Fails closed: anything missing or malformed turns a feature off
// and records a ConfigProblem code. Values are never echoed anywhere; only codes are.
import { normalizeAddress } from './address';
import type { Env } from './env';
import { ID_PATTERNS } from './ids';

export type Family = 'mail.read' | 'mail.write' | 'mail.send' | 'calendar.read' | 'calendar.write' | 'contacts.read' | 'contacts.write'
  // Linked work mail accounts (read-only, DESIGN §14): Microsoft 365 through Microsoft Graph, Gmail through the Gmail API.
  | 'm365.mail.read' | 'gmail.mail.read';
/** A linked work mail provider (DESIGN §14). */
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
  // Linked work mail accounts (§14): a provider's identity/app variables incomplete or malformed, its OAuth client secret
  // absent, or LINKED_TOKEN_KEY (seals the stored refresh tokens) absent or weak while a provider is configured.
  | 'm365_config_invalid' | 'm365_client_secret_missing' | 'gmail_config_invalid' | 'gmail_client_secret_missing'
  | 'linked_token_key_missing';

/** Microsoft 365: the work address, the Entra tenant (GUID or verified domain) and the app registration's client ID. */
export interface M365Config { address: string; tenant: string; clientId: string; hasSecret: boolean }
/** Gmail (Google Workspace): the work address and the Google OAuth web client's ID. */
export interface GmailConfig { address: string; clientId: string; hasSecret: boolean }
export interface LinkedConfig {
  m365: M365Config | null; gmail: GmailConfig | null;
  /** LINKED_TOKEN_KEY is set and strong (the SETUP_TOKEN rule). */
  hasKey: boolean;
}

export interface Config {
  hostname: string; origin: string; resource: string;     // 'mcp.example.com' | 'https://mcp.example.com' | origin + '/mcp'
  disabledByEnv: boolean;
  mail: { address: string; imapUser: string; smtpUser: string; domain: string } | null;
  dav: { user: string } | null;
  hasApplePassword: boolean;
  flags: Readonly<Record<Family, boolean>>; effective: Readonly<Record<Family, boolean>>;
  allowlist: ReadonlySet<string>;           // normalized lowercase
  selfAddresses: ReadonlySet<string>;       // MAIL_ADDRESS, DAV_USERNAME, and — when MAIL_ADDRESS's domain is icloud.com, me.com
                                            // or mac.com — the same local part @icloud.com, @me.com and @mac.com
  calendarWriteShared: ReadonlySet<string>; // valid CalendarIds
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
  /** Linked work mail accounts (§14). A provider is null when it is not configured (or its variables are invalid). */
  linked: Readonly<LinkedConfig>;
  problems: readonly ConfigProblem[];
}

/** Whether the owner can link `p` now: its variables are valid, and its client secret and LINKED_TOKEN_KEY are set. */
export function isLinkable(cfg: Pick<Config, 'linked'>, p: LinkedProvider): boolean {
  const a = cfg.linked[p];
  return a !== null && a.hasSecret && cfg.linked.hasKey;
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
  'm365.mail.read', 'gmail.mail.read',
] as const);

const FLAG_VARS: Readonly<Record<Family, keyof Env>> = {
  'mail.read': 'CAP_MAIL_READ', 'mail.write': 'CAP_MAIL_WRITE', 'mail.send': 'CAP_MAIL_SEND',
  'calendar.read': 'CAP_CALENDAR_READ', 'calendar.write': 'CAP_CALENDAR_WRITE',
  'contacts.read': 'CAP_CONTACTS_READ', 'contacts.write': 'CAP_CONTACTS_WRITE',
  'm365.mail.read': 'CAP_M365_MAIL_READ', 'gmail.mail.read': 'CAP_GMAIL_MAIL_READ',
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

export function parseConfig(env: Env): Config {
  const problems: ConfigProblem[] = [];
  const problem = (p: ConfigProblem): void => { if (!problems.includes(p)) problems.push(p); };
  const e = env as unknown as Record<string, unknown>;

  const flags = {} as Record<Family, boolean>;
  for (const f of FAMILIES) flags[f] = e[FLAG_VARS[f]] === 'true';
  const anyMail = flags['mail.read'] || flags['mail.write'] || flags['mail.send'];
  const anyDav = flags['calendar.read'] || flags['calendar.write'] || flags['contacts.read'] || flags['contacts.write'];

  // Hostname.
  const hostname = parseHostname(opt(e.PUBLIC_HOSTNAME));
  if (hostname === null) problem('hostname_invalid');
  const origin = hostname === null ? '' : `https://${hostname}`;
  const resource = hostname === null ? '' : `${origin}/mcp`;

  // Mail identity.
  const rawMail = opt(e.MAIL_ADDRESS);
  const mailAddress = rawMail === undefined ? null : normalizeAddress(rawMail);
  if ((rawMail !== undefined && mailAddress === null) || (rawMail === undefined && anyMail)) problem('mail_address_invalid');
  let mail: Config['mail'] = null;
  if (mailAddress !== null) {
    const rawImap = opt(e.IMAP_USERNAME);
    let imapUser: string | null;
    if (rawImap === undefined) imapUser = mailAddress;
    else if (rawImap.includes('@')) imapUser = normalizeAddress(rawImap);
    else imapUser = LOCAL_PART_RE.test(rawImap) ? rawImap : null;
    if (imapUser === null) problem('imap_user_invalid');
    else mail = { address: mailAddress, imapUser, smtpUser: mailAddress, domain: mailAddress.slice(mailAddress.lastIndexOf('@') + 1) };
  }

  // DAV identity.
  const rawDav = opt(e.DAV_USERNAME);
  const davUser = rawDav === undefined ? null : normalizeAddress(rawDav);
  const dav: Config['dav'] = davUser === null ? null : { user: davUser };
  if (dav === null && (anyDav || rawDav !== undefined)) problem('dav_user_missing');

  // Secrets (presence only).
  const hasApplePassword = typeof e.APPLE_APP_PASSWORD === 'string' && e.APPLE_APP_PASSWORD.length > 0;
  if (!hasApplePassword && (anyMail || anyDav)) problem('password_missing');
  if (setupTokenStrength(e.SETUP_TOKEN) === 'weak') problem('setup_token_weak');

  // Hard kill switch (fails closed; an unrecognised value disables and is a problem).
  const bridgeDisabled = parseBridgeDisabled(e.BRIDGE_DISABLED);
  if (bridgeDisabled.invalid) problem('bridge_disabled_invalid');

  // Effective families.
  const mailOk = mail !== null && hasApplePassword;
  const davOk = dav !== null && hasApplePassword;
  const effective = {} as Record<Family, boolean>;
  for (const f of FAMILIES) effective[f] = flags[f] && (f.startsWith('mail.') ? mailOk : davOk);

  // Time zone.
  const rawTz = opt(e.OWNER_TIMEZONE);
  let timeZone = 'UTC';
  if (rawTz !== undefined) {
    if (isValidTimeZone(rawTz)) timeZone = rawTz;
    else problem('timezone_invalid');
  }

  // Outbound allowlist: absent → [MAIL_ADDRESS]; present and empty → []; any invalid entry → [] + problem.
  const allowlist = new Set<string>();
  const rawAllow = e.OUTBOUND_ALLOWLIST;
  if (typeof rawAllow !== 'string') {
    if (mailAddress !== null) allowlist.add(mailAddress);
  } else if (rawAllow.trim().length > 0) {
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

  // Linked work mail accounts (§14). A provider counts as configured once any of its variables is set (or its switch is
  // on); then all of them must be valid, else it is null and `<provider>_config_invalid` is raised.
  const secretSet = (v: unknown): boolean => typeof v === 'string' && v.length > 0;
  const hasKey = setupTokenStrength(e.LINKED_TOKEN_KEY) === 'strong';
  let m365: M365Config | null = null;
  {
    const rawAddr = opt(e.M365_MAIL_ADDRESS);
    const rawTenant = opt(e.M365_TENANT_ID)?.toLowerCase();
    const rawClient = opt(e.M365_CLIENT_ID);
    if (rawAddr !== undefined || rawTenant !== undefined || rawClient !== undefined || flags['m365.mail.read']) {
      const address = rawAddr === undefined ? null : normalizeAddress(rawAddr);
      const tenant = rawTenant !== undefined && !SHARED_AUTHORITIES.has(rawTenant)
        && (GUID_RE.test(rawTenant) || parseHostname(rawTenant) !== null) ? rawTenant : null;
      const clientId = rawClient !== undefined && GUID_RE.test(rawClient) ? rawClient.toLowerCase() : null;
      if (address === null || tenant === null || clientId === null) problem('m365_config_invalid');
      else m365 = { address, tenant, clientId, hasSecret: secretSet(e.M365_CLIENT_SECRET) };
    }
  }
  let gmail: GmailConfig | null = null;
  {
    const rawAddr = opt(e.GMAIL_ADDRESS);
    const rawClient = opt(e.GMAIL_CLIENT_ID);
    if (rawAddr !== undefined || rawClient !== undefined || flags['gmail.mail.read']) {
      const address = rawAddr === undefined ? null : normalizeAddress(rawAddr);
      const clientId = rawClient !== undefined && GOOGLE_CLIENT_ID_RE.test(rawClient) ? rawClient : null;
      if (address === null || clientId === null) problem('gmail_config_invalid');
      else gmail = { address, clientId, hasSecret: secretSet(e.GMAIL_CLIENT_SECRET) };
    }
  }
  if (m365 !== null && !m365.hasSecret) problem('m365_client_secret_missing');
  if (gmail !== null && !gmail.hasSecret) problem('gmail_client_secret_missing');
  if ((m365 !== null || gmail !== null) && !hasKey) problem('linked_token_key_missing');
  const linked: LinkedConfig = {
    m365: m365 === null ? null : Object.freeze(m365), gmail: gmail === null ? null : Object.freeze(gmail), hasKey,
  };
  effective['m365.mail.read'] = flags['m365.mail.read'] && isLinkable({ linked }, 'm365');
  effective['gmail.mail.read'] = flags['gmail.mail.read'] && isLinkable({ linked }, 'gmail');

  return Object.freeze({
    hostname: hostname ?? '', origin, resource,
    disabledByEnv: bridgeDisabled.disabled,
    mail: mail === null ? null : Object.freeze(mail),
    dav: dav === null ? null : Object.freeze(dav),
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
    linked: Object.freeze(linked),
    problems: Object.freeze(problems),
  });
}

export const CONFIG_VARS = [
  'PUBLIC_HOSTNAME', 'MAIL_ADDRESS', 'IMAP_USERNAME', 'DAV_USERNAME', 'OWNER_TIMEZONE', 'OUTBOUND_ALLOWLIST',
  'CALENDAR_WRITE_SHARED', 'CAP_MAIL_READ', 'CAP_MAIL_WRITE', 'CAP_MAIL_SEND', 'CAP_CALENDAR_READ', 'CAP_CALENDAR_WRITE',
  'CAP_CONTACTS_READ', 'CAP_CONTACTS_WRITE', 'OAUTH_CLIENT_MODE', 'OAUTH_EXTRA_REDIRECT_URI', 'IP_ALLOWLIST_MODE',
  'IP_ALLOWLIST_EXTRA', 'LIMIT_SEND_PER_DAY', 'LIMIT_DRAFTS_PER_DAY', 'LIMIT_MAIL_UPDATES_PER_DAY', 'LIMIT_MAIL_TRASH_PER_DAY',
  'LIMIT_CALENDAR_WRITES_PER_DAY', 'LIMIT_CONTACT_WRITES_PER_DAY', 'LIMIT_DELETES_PER_DAY', 'IMAP_MAX_CONNECTIONS',
  'MAILBOX_OVERRIDES', 'BRIDGE_DISABLED', 'CAP_M365_MAIL_READ', 'CAP_GMAIL_MAIL_READ', 'M365_MAIL_ADDRESS', 'M365_TENANT_ID',
  'M365_CLIENT_ID', 'GMAIL_ADDRESS', 'GMAIL_CLIENT_ID',
] as const;

/** Memo key: every var value plus secret presence (and SETUP_TOKEN strength) and rate-limit binding presence. No secret value. */
export function configKey(env: Env): string {
  const e = env as unknown as Record<string, unknown>;
  const vars = CONFIG_VARS.map((k) => (typeof e[k] === 'string' ? e[k] : null));
  const pw = typeof e.APPLE_APP_PASSWORD === 'string' && e.APPLE_APP_PASSWORD.length > 0;
  const st = setupTokenStrength(e.SETUP_TOKEN);
  const set = (v: unknown): boolean => typeof v === 'string' && v.length > 0;
  const linked = [set(e.M365_CLIENT_SECRET), set(e.GMAIL_CLIENT_SECRET), setupTokenStrength(e.LINKED_TOKEN_KEY)];
  return JSON.stringify([vars, pw, st, e.RL_MCP != null, e.RL_AUTH != null, linked]);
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
