// The storage keys the Durable Object accepts (GATEWAY-DESIGN §8.4, §13.5; GATEWAY-CONTRACTS C§2.4, C§11). Pure literals
// and functions; imports nothing (source-scan rule), so the Durable Object never imports config or connector code.
//
// The live `icloud` account keeps exactly today's keys: bare quota keys (`send`, `drafts`, …, `imap-logins`), lease
// kinds `imap` and `smtp`, and the cache keys `dav:caldav`, `dav:carddav`, `mail:folders`. Every other scope gets a
// suffixed key. A suffixed `icloud` key is refused everywhere, because it would split today's counter or lease pool.
// From D2 the Durable Object ACCEPTS the widened forms; nothing writes them before D4b (SEC-105: readers first).

/** Every per-UTC-day quota action, in this order (equal to src/config/schema.ts QUOTA_ACTIONS; a test pins it). */
export const QUOTA_ACTIONS = ['send', 'drafts', 'mail-updates', 'mail-trash', 'calendar-writes', 'contact-writes', 'deletes'] as const;
export type StateQuotaAction = (typeof QUOTA_ACTIONS)[number];

/** The per-minute IMAP login quota. */
export const LOGIN_QUOTA = 'imap-logins';

/** Today's quota keys (the `icloud` alias): the daily actions plus the per-minute login quota. */
export const LEGACY_QUOTA_KEYS = [...QUOTA_ACTIONS, LOGIN_QUOTA] as const;
/** Today's lease kinds. */
export const LEGACY_LEASE_KINDS = ['imap', 'smtp'] as const;
/** Today's cache keys. */
export const LEGACY_CACHE_KEYS = ['dav:caldav', 'dav:carddav', 'mail:folders'] as const;

/** The account whose storage keeps today's bare keys (GATEWAY-DESIGN §13.5). */
export const LEGACY_STORAGE_ACCOUNT = 'icloud';

/** The largest `consumeQuotas` batch. */
export const MAX_QUOTA_ITEMS = 32;

/** The cache-key pattern of GATEWAY-CONTRACTS C§2.4 (today's three keys, capability probes, per-account connector caches). */
export const CACHE_KEY_RE = /^(?:dav:caldav|dav:carddav|mail:folders|caps:[a-z0-9:-]{1,80}|c:[a-z][a-z0-9-]{1,30}:[a-z0-9-]{1,31}:[a-z0-9:_-]{1,64})$/;

const TAG_RE = /^[a-z][a-z0-9-]{0,23}$/;
const ACCOUNT_RE = /^[a-z][a-z0-9-]{1,30}$/;

const has = (list: readonly string[], v: string): boolean => list.includes(v);

/** A tag name (the config schema's TagZ). */
export function isTagName(t: unknown): t is string {
  return typeof t === 'string' && TAG_RE.test(t);
}

/**
 * An account id as the config schema's AccountIdZ accepts it, `icloud` included (schema v4's per-account methods,
 * GATEWAY-DESIGN §13.1): `icloud` is the legacy alias whose rows stay where they are today (§13.5).
 */
export function isAccountId(a: unknown): a is string {
  return typeof a === 'string' && ACCOUNT_RE.test(a);
}

/** The providers a `links` row may name (the config schema's OAuth providers, in this order; a test pins it). */
export const LINK_PROVIDERS = ['microsoft', 'google'] as const;
export type StateLinkProvider = (typeof LINK_PROVIDERS)[number];

/** An account id that may carry a suffixed key: the config schema's AccountIdZ, except `icloud` (which keeps bare keys). */
export function isSuffixAccount(a: unknown): a is string {
  return typeof a === 'string' && ACCOUNT_RE.test(a) && a !== LEGACY_STORAGE_ACCOUNT;
}

/** `@g`, `@t:<tag>` or `@a:<account>` (account ≠ icloud). */
function isScopeSuffix(s: string): boolean {
  if (s === 'g') return true;
  if (s.startsWith('t:')) return isTagName(s.slice(2));
  if (s.startsWith('a:')) return isSuffixAccount(s.slice(2));
  return false;
}

/** A scoped daily key `<action>@g`, `<action>@t:<tag>` or `<action>@a:<account>`. */
function isScopedDailyKey(key: string): boolean {
  const at = key.indexOf('@');
  if (at < 0) return false;
  return has(QUOTA_ACTIONS, key.slice(0, at)) && isScopeSuffix(key.slice(at + 1));
}

/** `imap-logins@a:<account>` (account ≠ icloud). */
function isScopedLoginKey(key: string): boolean {
  const prefix = `${LOGIN_QUOTA}@a:`;
  return key.startsWith(prefix) && isSuffixAccount(key.slice(prefix.length));
}

// The web-tool counters (S3 ships the grammar, S4 writes them: SEC-105, readers first; decision 108). `web-calls@w:<id>` is
// one web tool's calls per UTC day, `web-calls@g` the global web calls per UTC day, `web-minute@w:<id>` one web tool's calls
// per minute. `<id>` is the stable id S4 assigns a web tool once and never changes on a rename. Their one writer in src/ is
// the web tool runner, src/gateway/web-tools/run.ts (S4; a source-scan rule pins that); the rows expire with their window, so
// accountPurge needs no row for them.

/** The per-UTC-day web counters' action name. */
export const WEB_CALLS = 'web-calls';
/** The per-minute web counter's action name. */
export const WEB_MINUTE = 'web-minute';

const WEB_ID_RE = /^[a-z][a-z0-9_-]{1,40}$/;

/** A stable web-tool id: `[a-z][a-z0-9_-]{1,40}`. */
export function isWebToolId(id: unknown): id is string {
  return typeof id === 'string' && WEB_ID_RE.test(id);
}

/** `web-calls@g` or `web-calls@w:<id>`: a per-UTC-day web key. */
function isWebDailyKey(key: string): boolean {
  if (key === `${WEB_CALLS}@g`) return true;
  const prefix = `${WEB_CALLS}@w:`;
  return key.startsWith(prefix) && isWebToolId(key.slice(prefix.length));
}

/** `web-minute@w:<id>`: a per-minute web key. */
function isWebMinuteKey(key: string): boolean {
  const prefix = `${WEB_MINUTE}@w:`;
  return key.startsWith(prefix) && isWebToolId(key.slice(prefix.length));
}

// The mail-filter counters (S3 ships the grammar, the next step writes them: SEC-105, readers first, exactly as for the `web-`
// keys above). All are per UTC day: `mf-classify@m:<account>` is one mail account's AI-classifier calls, `mf-classify@g` the
// global classifier calls, `mf-withheld@m:<account>` one account's messages the filter withheld, `mf-unchecked@m:<account>` how many of those
// could not be checked (added 2026-12-31; its writer and reader tolerate a Durable Object that does not know it yet), `mf-test@g` the global
// filter-test calls. `<account>` is the account-id grammar (`icloud` allowed: the key is a family of its own, not a bare
// legacy key). Nothing in src/ writes an `mf-` key in S3 (a source-scan rule with an empty allow-list pins that); the rows
// expire with their day, so accountPurge needs no row for them. quotaKeyFor and storageKeyFor cannot produce them.

/** The per-UTC-day mail-filter counters' action names. */
export const MF_CLASSIFY = 'mf-classify';
export const MF_WITHHELD = 'mf-withheld';
export const MF_UNCHECKED = 'mf-unchecked';
export const MF_TEST = 'mf-test';

/** `mf-classify@g`, `mf-test@g`, `mf-classify@m:<account>`, `mf-withheld@m:<account>` or `mf-unchecked@m:<account>`: a per-UTC-day mail-filter key. */
function isMailFilterDailyKey(key: string): boolean {
  if (key === `${MF_CLASSIFY}@g` || key === `${MF_TEST}@g`) return true;
  for (const action of [MF_CLASSIFY, MF_WITHHELD, MF_UNCHECKED]) {
    const prefix = `${action}@m:`;
    if (key.startsWith(prefix) && isAccountId(key.slice(prefix.length))) return true;
  }
  return false;
}

/**
 * A key `consumeQuota` accepts for `window`. Today's bare keys accept either window (as they always did); a scoped
 * daily key (and a `web-calls` or `mf-` key) needs the UTC-day window; a scoped login key (and a `web-minute` key) needs the
 * minute window. An unknown window is refused.
 */
export function isQuotaKey(key: unknown, window: unknown): boolean {
  if (typeof key !== 'string' || (window !== 'utc-day' && window !== 'minute')) return false;
  if (has(LEGACY_QUOTA_KEYS, key)) return true;
  if (isScopedDailyKey(key) || isWebDailyKey(key) || isMailFilterDailyKey(key)) return window === 'utc-day';
  if (isScopedLoginKey(key) || isWebMinuteKey(key)) return window === 'minute';
  return false;
}

/** A per-UTC-day key (`countQuota`, `consumeQuotas`): a daily action, bare or scoped, or a `web-calls` or `mf-` key; never a minute key. */
export function isDailyQuotaKey(key: unknown): boolean {
  if (typeof key !== 'string') return false;
  return has(QUOTA_ACTIONS, key) || isScopedDailyKey(key) || isWebDailyKey(key) || isMailFilterDailyKey(key);
}

/** A lease kind: `imap`, `smtp`, or `imap@<account>` / `smtp@<account>` (account ≠ icloud). */
export function isLeaseKind(kind: unknown): boolean {
  if (typeof kind !== 'string') return false;
  if (has(LEGACY_LEASE_KINDS, kind)) return true;
  const at = kind.indexOf('@');
  return at > 0 && has(LEGACY_LEASE_KINDS, kind.slice(0, at)) && isSuffixAccount(kind.slice(at + 1));
}

/** A cache key matching CACHE_KEY_RE. */
export function isCacheKey(key: unknown): boolean {
  return typeof key === 'string' && CACHE_KEY_RE.test(key);
}

const invalid = (): Error => new Error('state-keys: invalid key input');

/** The quota key of one cap scope (GATEWAY-DESIGN §8.4). Throws on an invalid scope or action. */
export function quotaKeyFor(scope: 'global' | `tag:${string}` | `account:${string}`, action: StateQuotaAction): string {
  if (typeof action !== 'string' || !has(QUOTA_ACTIONS, action)) throw invalid();
  if (scope === 'global') return `${action}@g`;
  if (typeof scope === 'string' && scope.startsWith('tag:') && isTagName(scope.slice(4))) return `${action}@t:${scope.slice(4)}`;
  if (typeof scope === 'string' && scope.startsWith('account:')) {
    const id = scope.slice(8);
    if (id === LEGACY_STORAGE_ACCOUNT) return action;
    if (isSuffixAccount(id)) return `${action}@a:${id}`;
  }
  throw invalid();
}

export type StorageConcern =
  | { quota: StateQuotaAction } | { lease: 'imap' | 'smtp' } | { cache: string } | { logins: true }
  | { idem: { tool: string; key: string } };

/**
 * The storage key for one account and concern (GATEWAY-CONTRACTS C§11): today's keys for `icloud`, suffixed keys
 * otherwise. A connector cache key is `<connector>:<key>` (a legacy key for `icloud` stays bare). Throws when the
 * result would not pass the Durable Object's validation.
 */
export function storageKeyFor(account: string, c: StorageConcern): string {
  const legacy = account === LEGACY_STORAGE_ACCOUNT;
  if (!legacy && !isSuffixAccount(account)) throw invalid();
  if (typeof c !== 'object' || c === null) throw invalid();
  if ('quota' in c) return quotaKeyFor(`account:${account}`, c.quota);
  if ('lease' in c) {
    if (!has(LEGACY_LEASE_KINDS, c.lease)) throw invalid();
    return legacy ? c.lease : `${c.lease}@${account}`;
  }
  if ('logins' in c) return legacy ? LOGIN_QUOTA : `${LOGIN_QUOTA}@a:${account}`;
  if ('cache' in c) {
    const key = legacy && has(LEGACY_CACHE_KEYS, c.cache) ? c.cache : `c:${account}:${c.cache}`;
    if (!isCacheKey(key)) throw invalid();
    return key;
  }
  if ('idem' in c && typeof c.idem.tool === 'string' && typeof c.idem.key === 'string') {
    return legacy ? `${c.idem.tool}:${c.idem.key}` : `${c.idem.tool}:${account}:${c.idem.key}`;
  }
  throw invalid();
}

// The per-account keys of one account other than `icloud`, as the purge of that account (schema v6, accountPurge) deletes
// them. `icloud` is refused: its keys are today's bare ones, shared with nothing else, and never purged.

/** Every quota key that belongs to `account` alone: each daily action's `<action>@a:<account>` (in QUOTA_ACTIONS order),
 *  then the per-minute `imap-logins@a:<account>`. Throws for `icloud` or an invalid account id. */
export function accountQuotaKeys(account: string): string[] {
  if (!isSuffixAccount(account)) throw invalid();
  return [...QUOTA_ACTIONS.map((a) => `${a}@a:${account}`), `${LOGIN_QUOTA}@a:${account}`];
}

/** The prefix of every cache key that belongs to `account` alone (`c:<account>:`, storageKeyFor's connector cache form). The
 *  `:` after the id keeps one account's prefix from matching another id that starts with it. Throws for `icloud` or an
 *  invalid account id. */
export function accountCachePrefix(account: string): string {
  if (!isSuffixAccount(account)) throw invalid();
  return `c:${account}:`;
}
