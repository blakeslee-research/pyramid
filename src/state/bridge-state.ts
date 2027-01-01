// BridgeState: the single SQLite-backed Durable Object that holds all atomic state (DESIGN §6.6).
//
// Atomicity: every RPC method does all of its reads and writes in one synchronous
// `ctx.storage.transactionSync` block, with no `await` between a read and the write that depends on it.
// A Durable Object only interleaves at `await` points, so each call is atomic and single-use operations
// (code claims, challenges, setup consumption, connect arming, leases, quotas) are race-free.
//
// Errors: argument violations throw a plain `Error` (they arrive at the caller as a plain Error over RPC
// and surface as `internal`); every expected outcome is a typed return value (§6.6).
//
// Storage hygiene: no plaintext secrets are stored. Sessions are stored by token hash; audit rows carry ids, not
// content; backups carry the previous ICS/VCF body and are deleted after 30 days. The refresh tokens of linked work
// mail accounts (§14) are stored only sealed (AES-GCM under a key derived from the LINKED_TOKEN_KEY Worker secret,
// which this object never sees).
//
// Storage bounds (review 2026-11-11), so neither can approach the object's storage limit (after which quotas and
// leases would fail closed and the owner could not sign in): at most LIMITS.auditMaxRows audit rows (the oldest are
// dropped), and stored backup bodies of at most LIMITS.backupMaxTotalBytes UTF-8 bytes (a new backup beyond that is
// refused, so the write that needs it fails closed). storageStats() reports both for the owner page.
//
// Schema v4 (GATEWAY-DESIGN §13.1, deploy D3) adds per-account rows with methods that have no caller yet (their first
// callers ship in D4b, SEC-105): `circuits` (breaker and health per account; at most 256 rows), `links` (per-account
// OAuth links, sealed tokens only; at most 64 rows), `card_index2` (per-account contact index), an optional `account`
// on audit and backup rows, and the `cursors` and `grant_views` tables (created; D6a adds cursorPut and cursorTake over `cursors`, whose first caller is D6b's `p2.` cursors in src/gateway/cursors.ts; D6b adds grantViewPut and grantViewGet over `grant_views`, with no caller yet, first caller D7a). The live `icloud`
// account (the legacy alias, §13.5) keeps today's rows: its breaker in `control`, its index in `card_index`, NULL
// account columns.
//
// Schema v5 (deploy D4c-0b, owner decisions 43-44) adds `control.mail_remove_to`, where mail_update's `remove` sends mail
// ('archive' unless the owner chooses 'trash' on the owner page), read and set only by getMailRemoveDefault and
// setMailRemoveDefault, which have no caller yet (their first callers ship in D4c-0c).
//
// Schema v6 (Run 2, deploy S1a) adds `settings_revs` (the owner's settings document, one row per revision, the newest 200
// kept) and `sealed_secrets` (panel-entered secrets, stored only sealed, at most 256 rows), with ten methods that have no
// caller yet (their first callers ship in S1b): settings get/apply/history/revision, secret put/get/delete/list, the
// per-account purge and the link scope update. This object never interprets a settings document or opens a secret.
import { DurableObject } from 'cloudflare:workers';
import { b64urlEncode } from '../core/crypto';
import type { Env } from '../core/env';
import { ERROR_MESSAGES } from '../core/errors';
import { LIMITS } from '../core/limits';
import type {
  AppleService, AuditEntry, BackupKind, BackupMeta, BridgeStateApi, CacheKey, CardIndexEntry, ChallengePurpose, CircuitState,
  ConnectArmTake, ControlState, EnrollInput, EnrollOutcome, EnrollmentState, IdemBeginResult, LeaseKind, LeaseResult, LockoutScope,
  LockoutStatus, OnceNamespace, QuotaKey, QuotaResult, StorageStats, StoredCredential, UseKind,
  DailyQuotaKey, LinkedAccountInfo, LinkedAccountRecord, LinkedProviderKey,
  AccountLeaseKind, QuotaItem, QuotasResult, ScopedCacheKey, ScopedDailyQuotaKey, ScopedQuotaKey,
  AccountArg, AccountHealth, LinkInfo, LinkProvider, LinkRecord, MailRemoveTarget,
  AccountPurgeCounts, SealedSecretInfo, SettingsApplyResult, SettingsGetResult, SettingsHistoryEntry, SettingsRevision,
} from '../core/state';
import {
  isAccountId, isCacheKey, isDailyQuotaKey, isLeaseKind, isQuotaKey, LEGACY_STORAGE_ACCOUNT, LINK_PROVIDERS, MAX_QUOTA_ITEMS,
  accountCachePrefix, accountQuotaKeys,
} from './state-keys';

// ---------------------------------------------------------------------------------------------
// Constants

const APPLE_SERVICES = ['imap', 'smtp', 'caldav', 'carddav'] as const;
const ONCE_NS = ['authcode', 'sent-append'] as const;
const PURPOSES = ['register', 'login', 'consent', 'add-passkey'] as const;
const LOCKOUT_SCOPES = ['passkey', 'setup', 'setup-global'] as const;
const USE_KINDS = ['webauthn', 'owner-action'] as const;
// Quota keys, lease kinds and cache keys are checked by ./state-keys (today's fixed forms plus the per-scope and
// per-account forms of GATEWAY-DESIGN §8.4; countQuota and consumeQuotas take per-day keys only, never imap-logins).
const QUOTA_WINDOWS = ['utc-day', 'minute'] as const;
const BACKUP_KINDS = ['event', 'contact'] as const;
const BACKUP_OPS = ['update', 'delete'] as const;
const IDEM_OUTCOMES = ['done', 'unknown', 'failed'] as const;
const ENROLL_MODES = ['setup', 'add'] as const;
const LINKED_PROVIDER_KEYS = ['m365', 'gmail'] as const;
/** Schema v5: the values setMailRemoveDefault accepts (`control.mail_remove_to`). */
const MAIL_REMOVE_TARGETS: readonly MailRemoveTarget[] = ['archive', 'trash'];
/** A sealed refresh token ('s1.' + iv + '.' + ciphertext, base64url): bounded well above any real token. */
const SEALED_RE = /^s1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{24,16384}$/;
const LINK_ID_RE = /^[A-Za-z0-9_-]{22}$/;
const MAX_ADDRESS = 254;
// Schema v4 per-account rows (GATEWAY-DESIGN §13.1, §14): argument limits and storage bounds.
/** One granted OAuth scope: 1-256 printable ASCII characters, no space. */
const LINK_SCOPE_RE = /^[\x21-\x7e]{1,256}$/;
const MAX_LINK_SCOPES = 32;
const MAX_HEALTH_ACCOUNTS = 32;
/** At most this many `circuits` rows. One is kept for the health row of `icloud`, so a new other account is refused
 *  once 255 other accounts have a row, and recording icloud's health is never refused. */
const MAX_CIRCUIT_ROWS = 256;
/** At most this many `links` rows; linking a new account beyond it is refused. */
const MAX_LINK_ROWS = 64;
/** At most this many DISTINCT accounts (other than icloud, which uses the legacy `card_index`) may hold rows in `card_index2`;
 *  the first apply of a new account beyond it is refused. The number of ROWS per account is unbounded, as in today's index. */
const MAX_INDEX_ACCOUNTS = 64;
// Schema v4 `cursors` (GATEWAY-DESIGN §13.1; first callers in the next deploy step): the lifetime is fixed here, not by the caller.
/** One cursor row lives this long; `expires_at` is the creation time plus this, so expiry order is creation order. */
const CURSOR_TTL_MS = 3600_000;
/** `state` of one cursor: at most 64 KiB (UTF-16 code units, as MAX_SUMMARY_JSON). */
const MAX_CURSOR_STATE = 65_536;
/** At most this many `cursors` rows: a put beyond it evicts the oldest rows. */
const MAX_CURSOR_ROWS = 5_000;
/** The alarm deletes at most this many expired `cursors` rows per run (the rest go on the next run; `cursorTake` ignores expired rows). */
const CURSOR_SWEEP_LIMIT = 1_000;
// Schema v4 `grant_views` (GATEWAY-DESIGN §13.1, §13.7; deploy D6b ships the two methods with no caller, first caller
// D7a): one row per (grant, config hash) in the v4 columns (grant_id, config_hash, view_json, computed_at = the last
// put or get; `widened` keeps its default 0, unused).
/** A grant id the grant-view rows accept: the owner page's grant-id rule (the provider's 16-character ids fit it). */
const GRANT_VIEW_GRANT_RE = /^[A-Za-z0-9_-]{1,64}$/;
/** A config hash: 64 lowercase hex characters (a SHA-256). */
const GRANT_VIEW_HASH_RE = /^[0-9a-f]{64}$/;
/** `view` is JSON text of at most this many characters (16 KiB, UTF-16 code units as MAX_CURSOR_STATE). */
const MAX_GRANT_VIEW = 16_384;
/** At most this many rows per grant (the oldest `computed_at` beyond it is evicted, never the row just written). */
const MAX_GRANT_VIEWS_PER_GRANT = 8;
/** At most this many rows in total (the oldest beyond it are evicted, never the row just written). */
const MAX_GRANT_VIEW_ROWS = 1_024;
/** Rows neither put nor read for this long are swept by the alarm. */
const GRANT_VIEW_UNUSED_MS = 400 * 86_400_000;
/** The alarm deletes at most this many unused grant-view rows per run. */
const GRANT_VIEW_SWEEP_LIMIT = 1_000;
/** The error code a failed authentication records as an account's last error. */
const AUTH_FAILED_CODE = 'upstream_auth_failed';
// Schema v6 `settings_revs` and `sealed_secrets` (Run 2 S1a; first callers S1b). The object checks shapes and bounds only:
// it never interprets a settings document and never opens a sealed secret.
/** At most this many settings revisions are kept: the oldest beyond it are evicted in the transaction that writes a new one. */
const MAX_SETTINGS_REVS = 200;
/** A settings document is JSON text of a plain object, at most this many UTF-8 bytes (1 MiB: the built-in tool descriptions, the
 *  presets and the web tools of the later steps can each take a few hundred KiB; 200 revisions of it are about 200 MiB at worst,
 *  and a SQLite row of it stays under the 2 MB row limit). */
const MAX_SETTINGS_DOC_BYTES = 1_048_576;
/** A change summary is 1..1,024 characters (UTF-16 code units, as the other string limits here). */
const MAX_SETTINGS_SUMMARY = 1_024;
/** What a summary may not contain: controls, format characters (bidirectional and zero-width), line or paragraph separators,
 *  lone surrogates. Everything else is printable. */
const SUMMARY_UNPRINTABLE_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;
/** A sealed secret's name: `app:`, `tool:` or `acct:`, then 1-95 of [a-z0-9:_.-] starting with a letter or digit. */
const SECRET_NAME_RE = /^(app|tool|acct):[a-z0-9][a-z0-9:_.-]{0,94}$/;
/** A sealed secret: `s1.` and one or more dot-separated base64url segments. WIDER than SEALED_RE (tokens) on purpose: this
 *  grammar is permanent once deployed and the object never opens the value, so it accepts today's `s1.<iv>.<ciphertext>`
 *  form (two segments) as well as a one-segment or a later key-id-carrying form. */
const SEALED_SECRET_RE = /^s1\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/;
/** A sealed secret is at most this many characters in total. */
const MAX_SEALED_SECRET = 16_384;
/** At most this many `sealed_secrets` rows: a NEW name beyond it is refused; replacing an existing name always fits. */
const MAX_SEALED_SECRET_ROWS = 256;

const LOCKOUT = {
  passkey: { max: 5, windowMs: 15 * 60_000, lockMs: 15 * 60_000 },
  setup: { max: 5, windowMs: 60 * 60_000, lockMs: 60 * 60_000 },
  // All addresses together, per configured setup token (auth/setup.ts keys it): bounds guessing whatever the source.
  'setup-global': { max: 50, windowMs: 60 * 60_000, lockMs: 60 * 60_000 },
} as const;
const CHALLENGES_PER_IP = 10;
/** A defensive bound only: since the 2026-11-11 review, only authenticated callers (setup token, owner session) store
 *  challenges. At the bound a new challenge is refused; a live challenge of another ipKey is never evicted. */
const CHALLENGES_TOTAL = 10_000;
const MAX_CREDENTIALS = 10;
const CIRCUIT_THRESHOLD = 3;
const IDEM_TTL_MS = 24 * 3600_000;
const RETENTION_MS = LIMITS.auditRetentionDays * 86_400_000;
/** Storage bounds: audit rows kept at most (oldest dropped); total UTF-8 bytes of stored backup bodies (new ones refused). */
const AUDIT_MAX_ROWS = LIMITS.auditMaxRows;
const BACKUP_MAX_TOTAL_BYTES = LIMITS.backupMaxTotalBytes;
const ALARM_INTERVAL_MS = 3600_000;
const WINDOW_MS = { 'utc-day': 86_400_000, minute: 60_000 } as const;

// Argument limits (§6.6 "Argument validation").
const MAX_KEY = 512;
const MAX_HREF = 2048;
const MAX_DECISION = 64;
const MAX_RESULT_JSON = 262_144;
const MAX_CACHE_VALUE = 524_288;
const MAX_SUMMARY_JSON = 65_536;
const MAX_BACKUP_BODY = LIMITS.maxBackupChars;   // 1,000,000 chars
const MAX_TARGETS = 50;
const MAX_INDEX_OPS = 500;
const MAX_CRED_NAME = 64;
const MAX_LIST_LIMIT = 500;
const MAX_PUBLIC_KEY_BYTES = 1024;
const MAX_TRANSPORTS = 10;
const MAX_TRANSPORT_LEN = 32;

// A backup body of 1,000,000 chars can be ~3 MB of UTF-8, above the 2 MB SQLite row limit,
// so bodies are stored in chunks of at most 200,000 UTF-16 code units (≤ 600 KB of UTF-8 each).
const BACKUP_CHUNK_CHARS = 200_000;

/** Test mode (Vite/Vitest set `import.meta.env.MODE`; the wrangler bundle leaves it undefined). Same check as app.ts. */
function isTestMode(): boolean {
  return (import.meta as { env?: { MODE?: string } }).env?.MODE === 'test';
}

// ---------------------------------------------------------------------------------------------
// Argument validation: a violation throws a plain Error naming the argument (never its value).

const invalidArg = (what: string): Error => new Error(`bridge-state: invalid argument ${what}`);

function str(v: unknown, what: string, max: number, allowEmpty = false): string {
  if (typeof v !== 'string' || v.length > max || (!allowEmpty && v.length === 0)) throw invalidArg(what);
  return v;
}
function num(v: unknown, what: string, integer = true): number {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || (integer && !Number.isInteger(v))) throw invalidArg(what);
  return v;
}
function positive(v: unknown, what: string): number {
  if (num(v, what) === 0) throw invalidArg(what);
  return v as number;
}
function oneOf<T extends string>(v: unknown, allowed: readonly T[], what: string): T {
  if (typeof v !== 'string' || !(allowed as readonly string[]).includes(v)) throw invalidArg(what);
  return v as T;
}
function bool(v: unknown, what: string): boolean {
  if (typeof v !== 'boolean') throw invalidArg(what);
  return v;
}
/** A key/kind accepted by a ./state-keys validator. */
function keyArg<T extends string>(v: unknown, ok: (x: unknown) => boolean, what: string): T {
  if (typeof v !== 'string' || !ok(v)) throw invalidArg(what);
  return v as T;
}
/** consumeQuotas items: a plain array of 1..MAX_QUOTA_ITEMS plain objects with exactly key/amount/limit; distinct per-day keys. */
function quotaItemsArg(v: unknown): QuotaItem[] {
  if (!Array.isArray(v) || v.length < 1 || v.length > MAX_QUOTA_ITEMS) throw invalidArg('items');
  const seen = new Set<string>();
  return v.map((x: unknown): QuotaItem => {
    if (x === null || typeof x !== 'object' || Array.isArray(x)) throw invalidArg('items[]');
    const proto = Object.getPrototypeOf(x) as unknown;
    if (proto !== Object.prototype && proto !== null) throw invalidArg('items[]');
    const keys = Object.keys(x);
    if (keys.length !== 3 || !keys.includes('key') || !keys.includes('amount') || !keys.includes('limit')) throw invalidArg('items[]');
    const o = x as Record<string, unknown>;
    const key = keyArg<QuotaItem['key']>(o.key, isDailyQuotaKey, 'items[].key');
    if (seen.has(key)) throw invalidArg('items[].key');
    seen.add(key);
    const amount = num(o.amount, 'items[].amount');
    const limit = o.limit === null ? null : num(o.limit, 'items[].limit');
    return { key, amount, limit };
  });
}
function obj(v: unknown, what: string): Record<string, unknown> {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) throw invalidArg(what);
  return v as Record<string, unknown>;
}
const S512 = (v: unknown, what: string): string => str(v, what, MAX_KEY);
const S2048 = (v: unknown, what: string): string => str(v, what, MAX_HREF);
/** An absolute expiry; fails closed if the arithmetic leaves the finite range. */
function expiry(t: number, ms: number, what: string): number {
  const e = t + ms;
  if (!Number.isFinite(e)) throw invalidArg(what);
  return e;
}

// Schema v4 arguments.
/** A config account id, `icloud` (the legacy alias) included. */
function accountArg(v: unknown, what = 'account'): string {
  return keyArg<string>(v, isAccountId, what);
}
/** The account of a link: never `icloud`, which has no row in `links` (its mail needs no OAuth link). */
function linkAccountArg(v: unknown): string {
  const a = accountArg(v);
  if (a === LEGACY_STORAGE_ACCOUNT) throw invalidArg('account');
  return a;
}
/** The optional account of recordAudit/putBackup: absent, null or `icloud` → NULL (the legacy alias); another account id as is. */
function optionalAccountArg(v: unknown): string | null {
  if (v === undefined || v === null || v === LEGACY_STORAGE_ACCOUNT) return null;
  return accountArg(v);
}
function sealedArg(v: unknown): string {
  if (typeof v !== 'string' || !SEALED_RE.test(v)) throw invalidArg('sealed');
  return v;
}
function linkIdArg(v: unknown): string {
  if (typeof v !== 'string' || !LINK_ID_RE.test(v)) throw invalidArg('linkId');
  return v;
}
/** 1-32 scopes, each 1-256 printable ASCII characters without a space; returned sorted and de-duplicated. */
function scopesArg(v: unknown): string[] {
  if (!Array.isArray(v) || v.length < 1 || v.length > MAX_LINK_SCOPES) throw invalidArg('scopes');
  for (const s of v) if (typeof s !== 'string' || !LINK_SCOPE_RE.test(s)) throw invalidArg('scopes[]');
  return [...new Set(v as string[])].sort();
}
/** 1-32 distinct account ids. */
function accountsArg(v: unknown): string[] {
  if (!Array.isArray(v) || v.length < 1 || v.length > MAX_HEALTH_ACCOUNTS) throw invalidArg('accounts');
  // Array.from visits every index (a hole is read as undefined and refused); map would skip holes.
  const list = Array.from(v as unknown[], (a) => accountArg(a, 'accounts[]'));
  if (new Set(list).size !== list.length) throw invalidArg('accounts');
  return list;
}
/** cardIndex2Apply's operations: the same rules (and messages) as cardIndexApply's, plus: no hole, undefined or null entry
 *  in either array (Array.from visits every index; the live cardIndexApply keeps its exact behaviour and does not use this). */
function cardIndexOpsArg(upserts: unknown, deleteHrefs: unknown): { ups: CardIndexEntry[]; dels: string[] } {
  if (!Array.isArray(upserts) || !Array.isArray(deleteHrefs) || upserts.length + deleteHrefs.length > MAX_INDEX_OPS) {
    throw invalidArg('upserts/deleteHrefs');
  }
  const ups = Array.from(upserts as unknown[], (u): CardIndexEntry => {
    const x = obj(u, 'upsert');
    return {
      href: S2048(x.href, 'upsert.href'), etag: S512(x.etag, 'upsert.etag'),
      summaryJson: str(x.summaryJson, 'upsert.summaryJson', MAX_SUMMARY_JSON),
    };
  });
  return { ups, dels: Array.from(deleteHrefs as unknown[], (h) => S2048(h, 'deleteHref')) };
}

// Schema v6 arguments.
/** A safe integer of at least `min` (revision numbers and limits). */
function intArg(v: unknown, what: string, min: number): number {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < min) throw invalidArg(what);
  return v;
}
/** A settings document: well-formed text of at most MAX_SETTINGS_DOC_BYTES UTF-8 bytes that parses as a JSON object (not an
 *  array, not null). Nothing else about it is checked. The code-unit count is tested first: UTF-8 is never shorter. */
function settingsDocArg(v: unknown): string {
  if (typeof v !== 'string' || v.length === 0 || v.length > MAX_SETTINGS_DOC_BYTES || !v.isWellFormed()
    || new TextEncoder().encode(v).byteLength > MAX_SETTINGS_DOC_BYTES) throw invalidArg('doc');
  let parsed: unknown;
  try {
    parsed = JSON.parse(v);
  } catch {
    throw invalidArg('doc');
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw invalidArg('doc');
  return v;
}
function summaryArg(v: unknown): string {
  const s = str(v, 'summary', MAX_SETTINGS_SUMMARY);
  if (SUMMARY_UNPRINTABLE_RE.test(s)) throw invalidArg('summary');
  return s;
}
function secretNameArg(v: unknown): string {
  if (typeof v !== 'string' || !SECRET_NAME_RE.test(v)) throw invalidArg('name');
  return v;
}
function sealedSecretArg(v: unknown): string {
  if (typeof v !== 'string' || v.length > MAX_SEALED_SECRET || !SEALED_SECRET_RE.test(v)) throw invalidArg('sealed');
  return v;
}
/** The scopes of the link scope update: as scopesArg (1-32 scopes, each 1-256 printable ASCII characters without a space;
 *  returned sorted and de-duplicated), and strictly: a plain array (Array.prototype) whose every index is its own entry, so
 *  a hole or an inherited entry is refused. */
function denseScopesArg(v: unknown): string[] {
  if (!Array.isArray(v) || Object.getPrototypeOf(v) !== Array.prototype || v.length < 1 || v.length > MAX_LINK_SCOPES) throw invalidArg('scopes');
  const out: string[] = [];
  for (let i = 0; i < v.length; i++) {
    if (!Object.hasOwn(v, i)) throw invalidArg('scopes[]');
    const s: unknown = v[i];
    if (typeof s !== 'string' || !LINK_SCOPE_RE.test(s)) throw invalidArg('scopes[]');
    out.push(s);
  }
  return [...new Set(out)].sort();
}

function validateCredential(c: unknown): StoredCredential {
  const x = obj(c, 'credential');
  const id = S512(x.id, 'credential.id');
  const pk = x.publicKey;
  if (!(pk instanceof Uint8Array) || pk.byteLength === 0 || pk.byteLength > MAX_PUBLIC_KEY_BYTES) throw invalidArg('credential.publicKey');
  const counter = num(x.counter, 'credential.counter');
  if (!Array.isArray(x.transports) || x.transports.length > MAX_TRANSPORTS) throw invalidArg('credential.transports');
  const transports = x.transports.map((t) => str(t, 'credential.transports[]', MAX_TRANSPORT_LEN));
  const name = str(x.name, 'credential.name', MAX_CRED_NAME, true);
  const createdAt = num(x.createdAt, 'credential.createdAt');
  const lastUsedAt = x.lastUsedAt === null ? null : num(x.lastUsedAt, 'credential.lastUsedAt');
  return { id, publicKey: pk, counter, transports, name, createdAt, lastUsedAt };
}

/** Copies the bytes into a fresh ArrayBuffer for an SQL BLOB binding. */
function blob(b: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(b.byteLength);
  copy.set(b);
  return copy.buffer;
}

/** Splits a string into chunks without separating a UTF-16 surrogate pair. */
function chunks(s: string, size: number): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    let end = Math.min(i + size, s.length);
    if (end < s.length) {
      const c = s.charCodeAt(end - 1);
      if (c >= 0xd800 && c <= 0xdbff) end--;
    }
    out.push(s.slice(i, end));
    i = end;
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// Schema and migrations (GATEWAY-DESIGN §13.2, SEC-91): the tolerant reader. MIGRATIONS[i] holds the steps that take the
// store from version i to i + 1, and the code version is MIGRATIONS.length. The constructor runs migrateSchema inside
// one transaction, so a failing step rolls back every statement and write of that open. `schema_meta` holds `version`
// (the applied version) and `min_reader` (the oldest code version that may still open the
// store; written by migrations, absent = equal to `version`). The rules:
//   - stored > code: refuse to start (throw) only if min_reader > code; otherwise run nothing and write nothing. Code one
//     step behind a newer schema can therefore always open the store, and the version is never written downward (a
//     downward write would make the next roll-forward re-run a migration).
//   - stored == code: nothing runs and nothing is written.
//   - stored < code: run the missing migrations in order, then write version = code (never below the stored value).
//   - A stored version or min_reader that is not a non-negative integer throws 'invalid schema_meta' before any step runs.
//   - migrateSchema (the reader) never writes min_reader, and an absent row counts as equal to the stored version. So every
//     migration that raises the version must record min_reader itself, explicitly (e.g. an INSERT that does nothing on
//     conflict): at or below the previous code's version when the change is additive and older code can still read the
//     store (v4: 3), so a one-step rollback still opens it; higher only when older code genuinely cannot read the new
//     schema. A migration that omits it leaves the row absent, the previous code then refuses the store, and a one-step
//     rollback locks the owner out (including passkey sign-in).
// Rules for every migration from v4 on (v1-v3 are frozen as shipped):
//   - Every statement is re-runnable: CREATE ... IF NOT EXISTS, or a guarded { addColumn } step (SQLite has no
//     ADD COLUMN IF NOT EXISTS), so a migration that runs twice is harmless.
//   - A column added to an existing table is nullable or has a DEFAULT, and every INSERT names its columns, so the code
//     one step behind keeps writing rows the newer schema accepts.
// Schema v4 (GATEWAY-DESIGN §13.1, P3 / deploy D3) is PURELY ADDITIVE: nothing existing is copied, rewritten or deleted,
// and `linked_accounts` is left untouched (SEC-112). Every statement is re-runnable (CREATE ... IF NOT EXISTS, guarded
// add-column steps, an insert that does nothing on conflict). The two added `account` columns are nullable with no
// DEFAULT (NULL = the legacy alias `icloud`, or not account-bound), so the D2 code keeps writing rows this schema accepts.
// The `icloud` account keeps today's rows (§13.5): its breaker in `control`, bare quota keys, lease kinds and cache keys,
// its contact index in `card_index`, NULL account columns; old and new code never disagree about where a row lives.
// v4's last statement records min_reader 3, so the D2 code (three migrations) still opens the store after a one-step
// rollback; without it the absent row would read as 4 and that rollback would lock the owner out. `cursors` and
// `grant_views` are created by v4 (one schema step); their methods and alarm-sweep bounds shipped one deploy before their
// first callers: cursorPut/cursorTake in D6a (first caller D6b, src/gateway/cursors.ts), grantViewPut/grantViewGet in D6b
// (no caller yet; first caller D7a).
// Schema v5 (owner decisions 43-44, deploy D4c-0b) is purely additive too: one guarded add-column step gives `control` the
// column `mail_remove_to TEXT NOT NULL DEFAULT 'archive'` (the only insert into `control` is v1's `(id)`, so older code
// that writes the row gets the default), and the insert that does nothing on conflict keeps min_reader at 3 (on a v4
// store it already holds 3), so the v4 code (D4c-0a) still opens the store after a one-step rollback and writes nothing.
// There is no CHECK constraint: getMailRemoveDefault reads anything other than 'trash' as 'archive'.
// Schema v6 (Run 2, deploy S1a) is purely additive too: two new tables, `settings_revs` and `sealed_secrets`, each created
// with CREATE TABLE IF NOT EXISTS and then checked by a { checkTable } step. CREATE ... IF NOT EXISTS silently accepts a
// pre-existing table of the same name with ANOTHER shape, so the check compares the table's columns (name, declared type,
// NOT NULL, default, primary-key position, in order) with the exact shape the statement creates and throws on any
// difference: the whole open then rolls back (no v6 table, the version row not advanced), as any failing step does. Both
// steps are re-runnable (a v6 store passes the check unchanged). No existing table or row is touched, and the insert that
// does nothing on conflict keeps min_reader at 3, so the v5 code (D6c) still opens a v6 store after a one-step rollback,
// writes nothing and never reads the two new tables.
// (Keep long comments out of the MIGRATIONS literal: test/security/source-scan.test.ts blanks comments to whitespace,
// and its import regex backtracks steeply over long whitespace runs there.)

/** One column as `pragma_table_info` reports it: name, declared type, NOT NULL (0/1), default (SQL text or null), pk position. */
export type TableColumn = readonly [name: string, type: string, notNull: 0 | 1, dflt: string | null, pk: number];
/** One migration step: an SQL statement, a column added only when `pragma_table_info(table)` lacks it, or a check that
 *  `table` exists as a table with exactly `columns` (in order); a check that fails throws, so the open rolls back. */
export type MigrationStep = string | { addColumn: [table: string, column: string, decl: string] }
  | { checkTable: [table: string, columns: readonly TableColumn[]] };

export const MIGRATIONS: readonly (readonly MigrationStep[])[] = [
  [
    `CREATE TABLE control (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      kill_switch INTEGER NOT NULL DEFAULT 0,
      oauth_client_id TEXT,
      connect_armed_until INTEGER,
      circuit_open INTEGER NOT NULL DEFAULT 0,
      circuit_failures INTEGER NOT NULL DEFAULT 0,
      circuit_opened_at INTEGER,
      circuit_fp TEXT,
      consumed_setup_hash TEXT,
      webauthn_user_id TEXT,
      next_backup_id INTEGER NOT NULL DEFAULT 1
    )`,
    `INSERT INTO control (id) VALUES (1)`,
    `CREATE TABLE claims (ns TEXT NOT NULL, key TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY (ns, key))`,
    `CREATE TABLE challenges (seq INTEGER PRIMARY KEY, challenge TEXT NOT NULL UNIQUE, purpose TEXT NOT NULL, bind TEXT NOT NULL,
      ip_key TEXT NOT NULL, expires_at INTEGER NOT NULL)`,
    `CREATE INDEX challenges_ip ON challenges (ip_key, seq)`,
    `CREATE INDEX challenges_exp ON challenges (expires_at)`,
    `CREATE TABLE lockouts (scope TEXT NOT NULL, ip_key TEXT NOT NULL, locked_until INTEGER NOT NULL, PRIMARY KEY (scope, ip_key))`,
    `CREATE TABLE lockout_failures (id INTEGER PRIMARY KEY, scope TEXT NOT NULL, ip_key TEXT NOT NULL, at INTEGER NOT NULL)`,
    `CREATE INDEX lockout_failures_key ON lockout_failures (scope, ip_key, at)`,
    `CREATE TABLE credentials (ord INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, public_key BLOB NOT NULL, counter INTEGER NOT NULL,
      transports TEXT NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL, last_used_at INTEGER)`,
    `CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, csrf_hash TEXT NOT NULL, expires_at INTEGER NOT NULL)`,
    `CREATE TABLE leases (kind TEXT NOT NULL, holder TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY (kind, holder))`,
    `CREATE TABLE quotas (key TEXT NOT NULL, win TEXT NOT NULL, win_id INTEGER NOT NULL, used INTEGER NOT NULL,
      expires_at INTEGER NOT NULL, PRIMARY KEY (key, win, win_id))`,
    `CREATE TABLE idem (key TEXT PRIMARY KEY, tool TEXT NOT NULL, fingerprint TEXT NOT NULL, state TEXT NOT NULL, result_json TEXT,
      expires_at INTEGER NOT NULL)`,
    `CREATE TABLE cache (key TEXT PRIMARY KEY, value TEXT NOT NULL, expires_at INTEGER NOT NULL)`,
    `CREATE TABLE card_index (collection TEXT NOT NULL, href TEXT NOT NULL, etag TEXT NOT NULL, summary_json TEXT NOT NULL,
      PRIMARY KEY (collection, href))`,
    `CREATE TABLE audit (seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, cid TEXT NOT NULL, tool TEXT NOT NULL, outcome TEXT NOT NULL,
      targets TEXT NOT NULL, decision TEXT)`,
    `CREATE INDEX audit_at ON audit (at)`,
    `CREATE TABLE backups (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, cid TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL,
      op TEXT NOT NULL, bytes INTEGER NOT NULL)`,
    `CREATE INDEX backups_at ON backups (at)`,
    `CREATE TABLE backup_chunks (backup_id INTEGER NOT NULL, idx INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (backup_id, idx))`,
  ],
  // v2 (auth-boundary review, 2026-11-11): the stateless-challenge HMAC key, and the grant epoch with the logical
  // clock that issues grant stamps (both values come from this one clock, so a skewed Worker clock cannot strand
  // a new grant behind the epoch). Single-use markers (claimUse) reuse the claims table under 'use:<kind>'.
  [
    `ALTER TABLE control ADD COLUMN challenge_key TEXT`,
    `ALTER TABLE control ADD COLUMN grants_not_before INTEGER NOT NULL DEFAULT 0`,
    `ALTER TABLE control ADD COLUMN grant_clock INTEGER NOT NULL DEFAULT 0`,
  ],
  // v3 (linked work mail accounts, §14): one row per provider; the refresh token only sealed.
  [
    `CREATE TABLE linked_accounts (provider TEXT PRIMARY KEY, address TEXT NOT NULL, sealed TEXT NOT NULL, link_id TEXT NOT NULL,
      linked_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
  ],
  // v4 (GATEWAY-DESIGN §13.1, P3 / deploy D3): per-account rows, purely additive (see "Schema v4" above).
  [
    `CREATE TABLE IF NOT EXISTS circuits (account TEXT PRIMARY KEY, open INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0,
      opened_at INTEGER, fp TEXT, last_ok_at INTEGER, last_error_code TEXT, last_error_at INTEGER)`,
    `CREATE TABLE IF NOT EXISTS links (account TEXT PRIMARY KEY, provider TEXT NOT NULL, address TEXT NOT NULL, sealed TEXT NOT NULL,
      link_id TEXT NOT NULL, scopes TEXT NOT NULL, linked_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
    `CREATE TABLE IF NOT EXISTS card_index2 (account TEXT NOT NULL, collection TEXT NOT NULL, href TEXT NOT NULL, etag TEXT NOT NULL,
      summary_json TEXT NOT NULL, PRIMARY KEY (account, collection, href))`,
    `CREATE TABLE IF NOT EXISTS cursors (handle TEXT PRIMARY KEY, grant_id TEXT NOT NULL, tool TEXT NOT NULL, qhash TEXT NOT NULL,
      state TEXT NOT NULL, expires_at INTEGER NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS cursors_exp ON cursors (expires_at)`,
    `CREATE TABLE IF NOT EXISTS grant_views (grant_id TEXT NOT NULL, config_hash TEXT NOT NULL, view_json TEXT NOT NULL,
      widened INTEGER NOT NULL DEFAULT 0, computed_at INTEGER NOT NULL, PRIMARY KEY (grant_id, config_hash))`,
    { addColumn: ['audit', 'account', 'TEXT'] },
    { addColumn: ['backups', 'account', 'TEXT'] },
    `INSERT INTO schema_meta (k, v) VALUES ('min_reader', 3) ON CONFLICT (k) DO NOTHING`,
  ],
  // v5 (owner decisions 43-44, deploy D4c-0b): where mail_update `remove` sends mail; 'archive' unless set on the owner page.
  [
    { addColumn: ['control', 'mail_remove_to', "TEXT NOT NULL DEFAULT 'archive'"] },
    `INSERT INTO schema_meta (k, v) VALUES ('min_reader', 3) ON CONFLICT (k) DO NOTHING`,
  ],
  // v6 (Run 2, deploy S1a): settings revisions and sealed panel secrets, each shape-checked (see "Schema v6" above).
  [
    `CREATE TABLE IF NOT EXISTS settings_revs (rev INTEGER PRIMARY KEY, at INTEGER NOT NULL, doc TEXT NOT NULL, summary TEXT NOT NULL,
      undo_of INTEGER)`,
    { checkTable: ['settings_revs', [['rev', 'INTEGER', 0, null, 1], ['at', 'INTEGER', 1, null, 0], ['doc', 'TEXT', 1, null, 0],
      ['summary', 'TEXT', 1, null, 0], ['undo_of', 'INTEGER', 0, null, 0]]] },
    `CREATE TABLE IF NOT EXISTS sealed_secrets (name TEXT PRIMARY KEY, sealed TEXT NOT NULL, at INTEGER NOT NULL)`,
    { checkTable: ['sealed_secrets', [['name', 'TEXT', 0, null, 1], ['sealed', 'TEXT', 1, null, 0], ['at', 'INTEGER', 1, null, 0]]] },
    `INSERT INTO schema_meta (k, v) VALUES ('min_reader', 3) ON CONFLICT (k) DO NOTHING`,
  ],
];

/** The schema version this code expects (exported for tests). */
export const SCHEMA_VERSION = MIGRATIONS.length;

const SQL_IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** The stored `version` (0 when absent) and `min_reader` (equal to the version when absent). */
function readSchemaMeta(sql: SqlStorage): { version: number; minReader: number } {
  const rows = sql.exec<{ k: string; v: number }>(`SELECT k, v FROM schema_meta WHERE k IN ('version', 'min_reader')`).toArray();
  // The column has INTEGER affinity but SQLite still stores text or reals; any present value must be a non-negative integer.
  const valid = (x: unknown): x is number => typeof x === 'number' && Number.isSafeInteger(x) && x >= 0;
  const rawVersion = rows.find((r) => r.k === 'version')?.v;
  const rawMin = rows.find((r) => r.k === 'min_reader')?.v;
  if ((rawVersion !== undefined && !valid(rawVersion)) || (rawMin !== undefined && !valid(rawMin))) throw new Error('bridge-state: invalid schema_meta');
  const version = rawVersion ?? 0;
  return { version, minReader: rawMin ?? version };
}

/** A { checkTable } step: throws unless `table` is a table whose columns are exactly `expected`, in order. Reads only. */
function checkTable(sql: SqlStorage, table: string, expected: readonly TableColumn[]): void {
  if (!SQL_IDENT.test(table)) throw new Error('bridge-state: invalid migration step');
  const mismatch = (): Error => new Error(`bridge-state: table ${table} has an unexpected shape`);
  if (sql.exec(`SELECT 1 AS x FROM sqlite_master WHERE type = 'table' AND name = ?`, table).toArray().length !== 1) throw mismatch();
  const got = sql.exec<{ name: string; type: string; notnull: number; dflt_value: string | null; pk: number }>(
    'SELECT name, type, "notnull", dflt_value, pk FROM pragma_table_info(?) ORDER BY cid', table).toArray();
  if (got.length !== expected.length) throw mismatch();
  got.forEach((c, i) => {
    const [name, type, notNull, dflt, pk] = expected[i]!;
    if (c.name !== name || c.type !== type || c.notnull !== notNull || c.dflt_value !== dflt || c.pk !== pk) throw mismatch();
  });
}

function runStep(sql: SqlStorage, step: MigrationStep): void {
  if (typeof step === 'string') {
    sql.exec(step);
    return;
  }
  if ('checkTable' in step) {
    checkTable(sql, step.checkTable[0], step.checkTable[1]);
    return;
  }
  const [table, column, decl] = step.addColumn;
  if (!SQL_IDENT.test(table) || !SQL_IDENT.test(column)) throw new Error('bridge-state: invalid migration step');
  if (sql.exec('SELECT 1 AS x FROM pragma_table_info(?) WHERE name = ?', table, column).toArray().length > 0) return;
  sql.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${decl}`);
}

/**
 * Brings the store to `migrations.length` under the tolerant-reader rules above. Call it inside a transaction: any
 * throw (a failing step, or a store this code may not open) must roll back everything it did. Never writes min_reader.
 */
export function migrateSchema(sql: SqlStorage, migrations: readonly (readonly MigrationStep[])[]): void {
  sql.exec('CREATE TABLE IF NOT EXISTS schema_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)');
  const { version: stored, minReader } = readSchemaMeta(sql);
  const code = migrations.length;
  if (stored > code) {
    if (minReader > code) throw new Error('bridge-state: schema requires newer code');
    return;
  }
  if (stored === code) return;
  for (let v = stored; v < code; v++) for (const step of migrations[v]!) runStep(sql, step);
  sql.exec(`INSERT INTO schema_meta (k, v) VALUES ('version', ?) ON CONFLICT (k) DO UPDATE SET v = MAX(schema_meta.v, excluded.v)`, code);
}

// ---------------------------------------------------------------------------------------------
// Row shapes

type Row = Record<string, SqlStorageValue>;
interface ControlRow extends Row {
  kill_switch: number; oauth_client_id: string | null; connect_armed_until: number | null; circuit_open: number;
  circuit_failures: number; circuit_opened_at: number | null; circuit_fp: string | null; consumed_setup_hash: string | null;
  webauthn_user_id: string | null; next_backup_id: number;
  challenge_key: string | null; grants_not_before: number; grant_clock: number;
  mail_remove_to: string;   // schema v5
}
interface CredentialRow extends Row {
  id: string; public_key: ArrayBuffer; counter: number; transports: string; name: string; created_at: number; last_used_at: number | null;
}
interface BackupRow extends Row { id: number; at: number; cid: string; kind: string; target: string; op: string; bytes: number;
  account: string | null }
interface LinkedRow extends Row { provider: string; address: string; sealed: string; link_id: string; linked_at: number; updated_at: number }
/** Schema v4. For `icloud` a `circuits` row holds only the health columns (its breaker stays in `control`). */
interface CircuitRow extends Row {
  account: string; open: number; failures: number; opened_at: number | null; fp: string | null;
  last_ok_at: number | null; last_error_code: string | null; last_error_at: number | null;
}
interface LinkRow extends Row {
  account: string; provider: string; address: string; sealed: string; link_id: string; scopes: string; linked_at: number; updated_at: number;
}
interface IndexRow extends Row { href: string; etag: string; summary_json: string }

function linkInfoOf(r: LinkRow): LinkInfo {
  return {
    account: r.account, provider: r.provider as LinkProvider, address: r.address, linkId: r.link_id,
    scopes: JSON.parse(r.scopes) as string[], linkedAt: r.linked_at, updatedAt: r.updated_at,
  };
}

/** Today's breaker transition (noteAppleAuth's rule), for any account: an ok closes it; failures count consecutively for
 *  one credential fingerprint (a new one restarts the count) and CIRCUIT_THRESHOLD of them open it. */
function breakerAfter(cur: CircuitState, storedFp: string | null, o: 'ok' | 'failed', fp: string, t: number): CircuitState {
  if (o === 'ok') return { ...CLOSED };
  const failures = fp === storedFp ? cur.consecutiveFailures + 1 : 1;
  const open = cur.open || failures >= CIRCUIT_THRESHOLD;
  return { open, consecutiveFailures: failures, openedAt: open ? (cur.openedAt ?? t) : null };
}
function circuitRowOf(r: CircuitRow): CircuitState {
  return { open: r.open === 1, consecutiveFailures: r.failures, openedAt: r.opened_at };
}

function linkedInfoOf(r: LinkedRow): LinkedAccountInfo {
  return { provider: r.provider as LinkedProviderKey, address: r.address, linkId: r.link_id, linkedAt: r.linked_at, updatedAt: r.updated_at };
}

const CLOSED: CircuitState = { open: false, consecutiveFailures: 0, openedAt: null };

function circuitOf(c: ControlRow): CircuitState {
  return { open: c.circuit_open === 1, consecutiveFailures: c.circuit_failures, openedAt: c.circuit_opened_at };
}
function credentialOf(r: CredentialRow): StoredCredential {
  return {
    id: r.id, publicKey: new Uint8Array(r.public_key), counter: r.counter, transports: JSON.parse(r.transports) as string[],
    name: r.name, createdAt: r.created_at, lastUsedAt: r.last_used_at,
  };
}
function backupMetaOf(r: BackupRow): BackupMeta {
  return {
    id: r.id, at: r.at, cid: r.cid, kind: r.kind as BackupKind, target: r.target, op: r.op as 'update' | 'delete', bytes: r.bytes,
    // Schema v4: only a non-NULL account is reported, so a legacy row's metadata is exactly as before.
    ...(typeof r.account === 'string' ? { account: r.account } : {}),
  };
}

// ---------------------------------------------------------------------------------------------

export class BridgeState extends DurableObject<Env> implements BridgeStateApi {
  readonly #sql: SqlStorage;
  /**
   * Time seam for every expiry decision. Tests replace this own property on the instance via `runInDurableObject`;
   * it is not reachable over RPC (own properties are not exposed, and RPC cannot assign properties), and it is read
   * only in test mode (see #now): a deployed Worker always uses the wall clock.
   */
  private clock: () => number = () => Date.now();

  /** The time of every expiry decision: the wall clock, or the test seam above in test mode only. */
  #now(): number {
    return isTestMode() ? this.clock() : Date.now();
  }

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#sql = ctx.storage.sql;
    ctx.storage.transactionSync(() => migrateSchema(this.#sql, MIGRATIONS));
    void ctx.blockConcurrencyWhile(async () => {
      if ((await ctx.storage.getAlarm()) === null) await ctx.storage.setAlarm(Date.now() + ALARM_INTERVAL_MS);
    });
  }

  // ----- internals -----

  #tx<T>(fn: () => T): T {
    return this.ctx.storage.transactionSync(fn);
  }

  #rows<T extends Row>(query: string, ...bindings: unknown[]): T[] {
    return this.#sql.exec<T>(query, ...bindings).toArray();
  }

  #first<T extends Row>(query: string, ...bindings: unknown[]): T | undefined {
    return this.#rows<T>(query, ...bindings)[0];
  }

  #control(): ControlRow {
    const c = this.#first<ControlRow>('SELECT * FROM control WHERE id = 1');
    if (c === undefined) throw new Error('bridge-state: control row missing');
    return c;
  }

  #credentialCount(): number {
    return this.#first<{ n: number }>('SELECT count(*) AS n FROM credentials')!.n;
  }

  /**
   * The next value of the grant clock: the wall clock, but always strictly above every stamp and epoch issued so far
   * (so it never runs backwards, whatever the wall clock does). Grant stamps and the epoch both come from it.
   */
  #nextGrantClock(c: ControlRow): number {
    return Math.max(this.#now(), c.grant_clock + 1);
  }

  /** Invalidates every grant stamped so far: grantsNotBefore moves past the last issued stamp. */
  #advanceEpoch(): number {
    const e = this.#nextGrantClock(this.#control());
    this.#sql.exec('UPDATE control SET grants_not_before = ?, grant_clock = ? WHERE id = 1', e, e);
    return e;
  }

  /** Total UTF-8 bytes of the stored backup bodies. */
  #backupBytes(): number {
    return this.#first<{ total: number }>('SELECT coalesce(sum(bytes), 0) AS total FROM backups')!.total;
  }

  #pruneRetention(t: number): void {
    const cutoff = t - RETENTION_MS;
    this.#sql.exec('DELETE FROM audit WHERE at <= ?', cutoff);
    this.#sql.exec('DELETE FROM backup_chunks WHERE backup_id IN (SELECT id FROM backups WHERE at <= ?)', cutoff);
    this.#sql.exec('DELETE FROM backups WHERE at <= ?', cutoff);
  }

  /** Normalizes one (scope, ipKey) lockout entry at time t; returns its live lock expiry (or null). */
  #lockoutEntry(scope: LockoutScope, ipKey: string, t: number): number | null {
    const lock = this.#first<{ locked_until: number }>('SELECT locked_until FROM lockouts WHERE scope = ? AND ip_key = ?', scope, ipKey);
    if (lock !== undefined && lock.locked_until <= t) {
      // An expired lock clears the entry entirely, including failures recorded while it was locked.
      this.#sql.exec('DELETE FROM lockouts WHERE scope = ? AND ip_key = ?', scope, ipKey);
      this.#sql.exec('DELETE FROM lockout_failures WHERE scope = ? AND ip_key = ?', scope, ipKey);
      return null;
    }
    this.#sql.exec('DELETE FROM lockout_failures WHERE scope = ? AND ip_key = ? AND at <= ?', scope, ipKey, t - LOCKOUT[scope].windowMs);
    return lock?.locked_until ?? null;
  }

  #lockoutView(scope: LockoutScope, ipKey: string, lockedUntil: number | null, t: number): LockoutStatus {
    const failures = this.#first<{ n: number }>(
      'SELECT count(*) AS n FROM lockout_failures WHERE scope = ? AND ip_key = ?', scope, ipKey)!.n;
    const locked = lockedUntil !== null && lockedUntil > t;
    return { locked, retryAfterSec: locked ? Math.ceil((lockedUntil - t) / 1000) : 0, failures };
  }

  /** Deletes every expired row (the hourly alarm). */
  #purgeExpired(t: number): void {
    this.#sql.exec('DELETE FROM claims WHERE expires_at <= ?', t);
    this.#sql.exec('DELETE FROM challenges WHERE expires_at <= ?', t);
    this.#sql.exec(`DELETE FROM lockout_failures WHERE EXISTS (SELECT 1 FROM lockouts l
      WHERE l.scope = lockout_failures.scope AND l.ip_key = lockout_failures.ip_key AND l.locked_until <= ?)`, t);
    this.#sql.exec('DELETE FROM lockouts WHERE locked_until <= ?', t);
    for (const scope of LOCKOUT_SCOPES) {
      this.#sql.exec('DELETE FROM lockout_failures WHERE scope = ? AND at <= ?', scope, t - LOCKOUT[scope].windowMs);
    }
    this.#sql.exec('DELETE FROM sessions WHERE expires_at <= ?', t);
    this.#sql.exec('DELETE FROM leases WHERE expires_at <= ?', t);
    this.#sql.exec('DELETE FROM quotas WHERE expires_at <= ?', t);
    this.#sql.exec('DELETE FROM idem WHERE expires_at <= ?', t);
    this.#sql.exec('DELETE FROM cache WHERE expires_at <= ?', t);
    this.#sql.exec('DELETE FROM cursors WHERE rowid IN (SELECT rowid FROM cursors WHERE expires_at <= ? LIMIT ?)', t, CURSOR_SWEEP_LIMIT);
    this.#sql.exec('DELETE FROM grant_views WHERE rowid IN (SELECT rowid FROM grant_views WHERE computed_at <= ? LIMIT ?)',
      t - GRANT_VIEW_UNUSED_MS, GRANT_VIEW_SWEEP_LIMIT);
    this.#sql.exec('UPDATE control SET connect_armed_until = NULL WHERE id = 1 AND connect_armed_until <= ?', t);
    this.#pruneRetention(t);
  }

  override async alarm(): Promise<void> {
    this.#tx(() => this.#purgeExpired(this.#now()));
    await this.ctx.storage.setAlarm(Date.now() + ALARM_INTERVAL_MS);
  }

  // ----- control -----

  async getControl(): Promise<ControlState> {
    return this.#tx(() => {
      const t = this.#now();
      const c = this.#control();
      return {
        killSwitch: c.kill_switch === 1,
        circuit: circuitOf(c),
        oauthClientId: c.oauth_client_id,
        hasCredentials: this.#credentialCount() > 0,
        connectArmedUntil: c.connect_armed_until !== null && c.connect_armed_until > t ? c.connect_armed_until : null,
        grantsNotBefore: c.grants_not_before,
      };
    });
  }

  async setKillSwitch(on: boolean): Promise<void> {
    const v = bool(on, 'on');
    this.#tx(() => { this.#sql.exec('UPDATE control SET kill_switch = ? WHERE id = 1', v ? 1 : 0); });
  }

  async setOAuthClientId(clientId: string | null): Promise<void> {
    const v = clientId === null ? null : S512(clientId, 'clientId');
    this.#tx(() => { this.#sql.exec('UPDATE control SET oauth_client_id = ? WHERE id = 1', v); });
  }

  async armConnect(untilMs: number): Promise<void> {
    const until = num(untilMs, 'untilMs');
    this.#tx(() => {
      // Defence in depth: arming never lasts longer than LIMITS.connectArmMs from now (§2.1 step 2).
      const capped = Math.min(until, this.#now() + LIMITS.connectArmMs);
      this.#sql.exec('UPDATE control SET connect_armed_until = ? WHERE id = 1', capped);
    });
  }

  async disarmConnect(): Promise<void> {
    this.#tx(() => { this.#sql.exec('UPDATE control SET connect_armed_until = NULL WHERE id = 1'); });
  }

  // Schema v5 (D4c-0b; first callers in D4c-0c): where mail_update's `remove` sends mail. Fail-safe read: any stored value
  // other than exactly 'trash' reads as 'archive'.
  async getMailRemoveDefault(): Promise<MailRemoveTarget> {
    return this.#tx(() => (this.#control().mail_remove_to === 'trash' ? 'trash' : 'archive'));
  }

  async setMailRemoveDefault(to: MailRemoveTarget): Promise<void> {
    const v = oneOf(to, MAIL_REMOVE_TARGETS, 'to');
    this.#tx(() => { this.#sql.exec('UPDATE control SET mail_remove_to = ? WHERE id = 1', v); });
  }

  // ----- circuit breaker -----

  async checkCircuit(fingerprint: string): Promise<CircuitState> {
    const fp = S512(fingerprint, 'fingerprint');
    return this.#tx(() => {
      const c = this.#control();
      if (c.circuit_open === 1 && fp !== c.circuit_fp) {
        this.#sql.exec(`UPDATE control SET circuit_open = 0, circuit_failures = 0, circuit_opened_at = NULL, circuit_fp = ? WHERE id = 1`, fp);
        return { ...CLOSED };
      }
      return circuitOf(c);
    });
  }

  async noteAppleAuth(svc: AppleService, outcome: 'ok' | 'failed', fingerprint: string): Promise<CircuitState> {
    oneOf(svc, APPLE_SERVICES, 'svc');
    const o = oneOf(outcome, ['ok', 'failed'] as const, 'outcome');
    const fp = S512(fingerprint, 'fingerprint');
    return this.#tx(() => {
      const c = this.#control();
      let next: CircuitState;
      if (o === 'ok') {
        next = { ...CLOSED };
      } else {
        // Failures count consecutively for one credential; a new fingerprint starts the count afresh.
        const failures = fp === c.circuit_fp ? c.circuit_failures + 1 : 1;
        const open = c.circuit_open === 1 || failures >= CIRCUIT_THRESHOLD;
        next = { open, consecutiveFailures: failures, openedAt: open ? (c.circuit_opened_at ?? this.#now()) : null };
      }
      this.#sql.exec(`UPDATE control SET circuit_open = ?, circuit_failures = ?, circuit_opened_at = ?, circuit_fp = ? WHERE id = 1`,
        next.open ? 1 : 0, next.consecutiveFailures, next.openedAt, fp);
      return next;
    });
  }

  async resetCircuit(): Promise<void> {
    this.#tx(() => { this.#sql.exec('UPDATE control SET circuit_open = 0, circuit_failures = 0, circuit_opened_at = NULL WHERE id = 1'); });
  }

  // ----- single-use claims -----

  async claimOnce(ns: OnceNamespace, key: string, ttlSec: number): Promise<boolean> {
    oneOf(ns, ONCE_NS, 'ns');
    S512(key, 'key');
    const ttl = positive(ttlSec, 'ttlSec');
    return this.#tx(() => {
      const t = this.#now();
      const row = this.#first<{ expires_at: number }>('SELECT expires_at FROM claims WHERE ns = ? AND key = ?', ns, key);
      if (row !== undefined && row.expires_at > t) return false;
      this.#sql.exec(`INSERT INTO claims (ns, key, expires_at) VALUES (?, ?, ?)
        ON CONFLICT (ns, key) DO UPDATE SET expires_at = excluded.expires_at`, ns, key, expiry(t, ttl * 1000, 'ttlSec'));
      return true;
    });
  }

  async releaseOnce(ns: OnceNamespace, key: string): Promise<void> {
    oneOf(ns, ONCE_NS, 'ns');
    S512(key, 'key');
    this.#tx(() => { this.#sql.exec('DELETE FROM claims WHERE ns = ? AND key = ?', ns, key); });
  }

  // ----- WebAuthn challenges -----

  async putChallenge(purpose: ChallengePurpose, challenge: string, bind: string, ttlSec: number, ipKey: string): Promise<void> {
    oneOf(purpose, PURPOSES, 'purpose');
    S512(challenge, 'challenge');
    S512(bind, 'bind');
    S512(ipKey, 'ipKey');
    const ttl = positive(ttlSec, 'ttlSec');
    this.#tx(() => {
      const t = this.#now();
      const exp = expiry(t, ttl * 1000, 'ttlSec');
      this.#sql.exec('DELETE FROM challenges WHERE expires_at <= ?', t);
      // The same challenge value replaces the old entry.
      this.#sql.exec('DELETE FROM challenges WHERE challenge = ?', challenge);
      // ≤ 10 live per ipKey: this ipKey's own oldest make room (SEC-49).
      this.#sql.exec(`DELETE FROM challenges WHERE seq IN (SELECT seq FROM challenges WHERE ip_key = ? ORDER BY seq DESC LIMIT -1 OFFSET ?)`,
        ipKey, CHALLENGES_PER_IP - 1);
      // ≤ 10,000 in total, never by evicting another caller's live challenge: at the cap the new one is refused
      // (the throw rolls this whole transaction back).
      if (this.#first<{ n: number }>('SELECT count(*) AS n FROM challenges')!.n >= CHALLENGES_TOTAL) {
        throw new Error('bridge-state: challenge store full');
      }
      this.#sql.exec('INSERT INTO challenges (challenge, purpose, bind, ip_key, expires_at) VALUES (?, ?, ?, ?, ?)',
        challenge, purpose, bind, ipKey, exp);
    });
  }

  async takeChallenge(purpose: ChallengePurpose, challenge: string, bind: string): Promise<boolean> {
    oneOf(purpose, PURPOSES, 'purpose');
    S512(challenge, 'challenge');
    S512(bind, 'bind');
    return this.#tx(() => {
      const c = this.#first<{ purpose: string; bind: string; expires_at: number }>(
        'SELECT purpose, bind, expires_at FROM challenges WHERE challenge = ?', challenge);
      if (c === undefined) return false;
      // Single use: any take of an existing challenge consumes it, matching or not.
      this.#sql.exec('DELETE FROM challenges WHERE challenge = ?', challenge);
      return c.purpose === purpose && c.bind === bind && c.expires_at > this.#now();
    });
  }

  // ----- per-IP lockouts (never global) -----

  async lockoutStatus(scope: LockoutScope, ipKey: string): Promise<LockoutStatus> {
    const s = oneOf(scope, LOCKOUT_SCOPES, 'scope');
    S512(ipKey, 'ipKey');
    return this.#tx(() => {
      const t = this.#now();
      return this.#lockoutView(s, ipKey, this.#lockoutEntry(s, ipKey, t), t);
    });
  }

  async recordFailure(scope: LockoutScope, ipKey: string): Promise<LockoutStatus> {
    const s = oneOf(scope, LOCKOUT_SCOPES, 'scope');
    S512(ipKey, 'ipKey');
    return this.#tx(() => {
      const t = this.#now();
      let lockedUntil = this.#lockoutEntry(s, ipKey, t);
      this.#sql.exec('INSERT INTO lockout_failures (scope, ip_key, at) VALUES (?, ?, ?)', s, ipKey, t);
      if (lockedUntil === null) {
        const n = this.#first<{ n: number }>('SELECT count(*) AS n FROM lockout_failures WHERE scope = ? AND ip_key = ?', s, ipKey)!.n;
        if (n >= LOCKOUT[s].max) {
          lockedUntil = t + LOCKOUT[s].lockMs;
          this.#sql.exec('INSERT INTO lockouts (scope, ip_key, locked_until) VALUES (?, ?, ?)', s, ipKey, lockedUntil);
        }
      }
      return this.#lockoutView(s, ipKey, lockedUntil, t);
    });
  }

  async clearFailures(scope: LockoutScope, ipKey: string): Promise<void> {
    const s = oneOf(scope, LOCKOUT_SCOPES, 'scope');
    S512(ipKey, 'ipKey');
    this.#tx(() => {
      this.#sql.exec('DELETE FROM lockouts WHERE scope = ? AND ip_key = ?', s, ipKey);
      this.#sql.exec('DELETE FROM lockout_failures WHERE scope = ? AND ip_key = ?', s, ipKey);
    });
  }

  // ----- enrollment and credentials -----

  async getEnrollment(): Promise<EnrollmentState> {
    return this.#tx(() => {
      const c = this.#control();
      let userId = c.webauthn_user_id;
      if (userId === null) {
        const b = new Uint8Array(32);
        crypto.getRandomValues(b);
        userId = b64urlEncode(b);
        this.#sql.exec('UPDATE control SET webauthn_user_id = ? WHERE id = 1', userId);
      }
      return { hasCredentials: this.#credentialCount() > 0, consumedSetupHash: c.consumed_setup_hash, webauthnUserId: userId };
    });
  }

  async listCredentials(): Promise<StoredCredential[]> {
    return this.#tx(() => this.#rows<CredentialRow>(
      'SELECT id, public_key, counter, transports, name, created_at, last_used_at FROM credentials ORDER BY ord').map(credentialOf));
  }

  #insertCredential(c: StoredCredential): void {
    this.#sql.exec(`INSERT INTO credentials (id, public_key, counter, transports, name, created_at, last_used_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)`, c.id, blob(c.publicKey), c.counter, JSON.stringify(c.transports), c.name, c.createdAt, c.lastUsedAt);
  }

  async enrollCredential(input: EnrollInput): Promise<EnrollOutcome> {
    const x = obj(input, 'input');
    const mode = oneOf(x.mode, ENROLL_MODES, 'mode');
    const credential = validateCredential(x.credential);
    const setupHash = mode === 'setup' ? S512(x.setupHash, 'setupHash') : null;
    const sessionHash = mode === 'add' && x.sessionHash !== undefined ? S512(x.sessionHash, 'sessionHash') : null;
    return this.#tx((): EnrollOutcome => {
      if (setupHash !== null) {
        // One transaction: replace all credentials, consume the setup hash, delete every owner session, disarm, and
        // invalidate every grant issued so far (the KV revocation that follows is hygiene, not the guarantee).
        if (this.#control().consumed_setup_hash === setupHash) return { ok: false, reason: 'setup_consumed' };
        const replaced = this.#credentialCount();
        this.#sql.exec('DELETE FROM credentials');
        this.#insertCredential(credential);
        this.#sql.exec('UPDATE control SET consumed_setup_hash = ?, connect_armed_until = NULL WHERE id = 1', setupHash);
        this.#sql.exec('DELETE FROM sessions');
        this.#advanceEpoch();
        return { ok: true, replaced };
      }
      // A recovery (setup) or a passkey deletion that ended this session since the request began wins.
      if (sessionHash !== null
        && this.#first('SELECT 1 AS x FROM sessions WHERE token_hash = ? AND expires_at > ?', sessionHash, this.#now()) === undefined) {
        return { ok: false, reason: 'no_session' };
      }
      if (this.#first('SELECT 1 AS x FROM credentials WHERE id = ?', credential.id) !== undefined) return { ok: false, reason: 'duplicate' };
      if (this.#credentialCount() >= MAX_CREDENTIALS) return { ok: false, reason: 'too_many' };
      this.#insertCredential(credential);
      return { ok: true, replaced: 0 };
    });
  }

  async updateCredentialUse(id: string, counter: number): Promise<void> {
    S512(id, 'id');
    num(counter, 'counter');
    this.#tx(() => { this.#sql.exec('UPDATE credentials SET counter = ?, last_used_at = ? WHERE id = ?', counter, this.#now(), id); });
  }

  async deleteCredential(id: string, keepSession?: string): Promise<boolean> {
    S512(id, 'id');
    const keep = keepSession === undefined ? null : S512(keepSession, 'keepSession');
    return this.#tx(() => {
      if (this.#first('SELECT 1 AS x FROM credentials WHERE id = ?', id) === undefined) return false;
      if (this.#credentialCount() <= 1) return false;
      this.#sql.exec('DELETE FROM credentials WHERE id = ?', id);
      if (keep !== null) this.#sql.exec('DELETE FROM sessions WHERE token_hash != ?', keep);
      return true;
    });
  }

  // ----- owner sessions (stored by hash only) -----

  async createSession(tokenHash: string, csrfHash: string, ttlSec: number): Promise<void> {
    S512(tokenHash, 'tokenHash');
    S512(csrfHash, 'csrfHash');
    const ttl = positive(ttlSec, 'ttlSec');
    this.#tx(() => {
      this.#sql.exec(`INSERT INTO sessions (token_hash, csrf_hash, expires_at) VALUES (?, ?, ?)
        ON CONFLICT (token_hash) DO UPDATE SET csrf_hash = excluded.csrf_hash, expires_at = excluded.expires_at`,
      tokenHash, csrfHash, expiry(this.#now(), ttl * 1000, 'ttlSec'));
    });
  }

  async getSession(tokenHash: string): Promise<{ csrfHash: string; expiresAt: number } | null> {
    S512(tokenHash, 'tokenHash');
    return this.#tx(() => {
      const s = this.#first<{ csrf_hash: string; expires_at: number }>(
        'SELECT csrf_hash, expires_at FROM sessions WHERE token_hash = ?', tokenHash);
      if (s === undefined) return null;
      if (s.expires_at <= this.#now()) {
        this.#sql.exec('DELETE FROM sessions WHERE token_hash = ?', tokenHash);
        return null;
      }
      return { csrfHash: s.csrf_hash, expiresAt: s.expires_at };
    });
  }

  async deleteSession(tokenHash: string): Promise<void> {
    S512(tokenHash, 'tokenHash');
    this.#tx(() => { this.#sql.exec('DELETE FROM sessions WHERE token_hash = ?', tokenHash); });
  }

  // ----- leases -----

  async acquireLease(kind: LeaseKind | AccountLeaseKind, holder: string, ttlMs: number, max: number): Promise<LeaseResult> {
    keyArg(kind, isLeaseKind, 'kind');
    S512(holder, 'holder');
    const ttl = positive(ttlMs, 'ttlMs');
    const cap = positive(max, 'max');
    return this.#tx((): LeaseResult => {
      const t = this.#now();
      const exp = expiry(t, ttl, 'ttlMs');
      this.#sql.exec('DELETE FROM leases WHERE kind = ? AND expires_at <= ?', kind, t);
      const mine = this.#first('SELECT 1 AS x FROM leases WHERE kind = ? AND holder = ?', kind, holder) !== undefined;
      const live = this.#first<{ n: number; soonest: number | null }>(
        'SELECT count(*) AS n, min(expires_at) AS soonest FROM leases WHERE kind = ?', kind)!;
      if (mine || live.n < cap) {
        this.#sql.exec(`INSERT INTO leases (kind, holder, expires_at) VALUES (?, ?, ?)
          ON CONFLICT (kind, holder) DO UPDATE SET expires_at = excluded.expires_at`, kind, holder, exp);
        return { granted: true };
      }
      return { granted: false, retryAfterMs: Math.max(1, Math.ceil((live.soonest ?? t + 1) - t)) };
    });
  }

  async releaseLease(kind: LeaseKind | AccountLeaseKind, holder: string): Promise<void> {
    keyArg(kind, isLeaseKind, 'kind');
    S512(holder, 'holder');
    this.#tx(() => { this.#sql.exec('DELETE FROM leases WHERE kind = ? AND holder = ?', kind, holder); });
  }

  // ----- quotas -----

  async consumeQuota(key: QuotaKey | ScopedQuotaKey, amount: number, limit: number, window: 'utc-day' | 'minute'): Promise<QuotaResult> {
    keyArg(key, (k) => isQuotaKey(k, 'utc-day') || isQuotaKey(k, 'minute'), 'key');
    num(amount, 'amount');
    num(limit, 'limit');
    const win = oneOf(window, QUOTA_WINDOWS, 'window');
    // A scoped daily key needs the UTC-day window, a scoped login key the minute window (today's keys take either).
    if (!isQuotaKey(key, win)) throw invalidArg('window');
    return this.#tx((): QuotaResult => {
      const span = WINDOW_MS[win];
      const winId = Math.floor(this.#now() / span);
      const used = this.#first<{ used: number }>(
        'SELECT used FROM quotas WHERE key = ? AND win = ? AND win_id = ?', key, win, winId)?.used ?? 0;
      // All-or-nothing: either the whole amount fits or nothing is consumed; amount 0 is a read.
      const allowed = used + amount <= limit;
      if (allowed && amount > 0) {
        this.#sql.exec(`INSERT INTO quotas (key, win, win_id, used, expires_at) VALUES (?, ?, ?, ?, ?)
          ON CONFLICT (key, win, win_id) DO UPDATE SET used = excluded.used`, key, win, winId, used + amount, (winId + 1) * span);
      }
      return { allowed, used: allowed ? used + amount : used, limit };
    });
  }

  /**
   * Non-enforcing count for a per-day action with no cap configured: adds `amount` to today's (UTC day) row of the same
   * counter consumeQuota uses, so a cap set later the same day sees today's usage. Saturates at MAX_SAFE_INTEGER; 0 reads.
   */
  async countQuota(key: DailyQuotaKey | ScopedDailyQuotaKey, amount: number): Promise<{ used: number }> {
    keyArg(key, isDailyQuotaKey, 'key');
    num(amount, 'amount');
    return this.#tx((): { used: number } => {
      const span = WINDOW_MS['utc-day'];
      const winId = Math.floor(this.#now() / span);
      const used = this.#first<{ used: number }>(
        'SELECT used FROM quotas WHERE key = ? AND win = ? AND win_id = ?', key, 'utc-day', winId)?.used ?? 0;
      if (amount === 0) return { used };
      const next = Math.min(Number.MAX_SAFE_INTEGER, used + amount);
      this.#sql.exec(`INSERT INTO quotas (key, win, win_id, used, expires_at) VALUES (?, ?, ?, ?, ?)
        ON CONFLICT (key, win, win_id) DO UPDATE SET used = excluded.used`, key, 'utc-day', winId, next, (winId + 1) * span);
      return { used: next };
    });
  }

  /**
   * Several per-day counters in ONE transaction (GATEWAY-DESIGN §8.2; D2: no caller yet, signature frozen). Every row is
   * read first; if any capped item would exceed its limit, the first such index is returned and nothing is written;
   * otherwise each item with amount > 0 is added (capped: used + amount; null limit: saturating, as countQuota). Same
   * rows as consumeQuota('…', …, 'utc-day') and countQuota for the same key.
   */
  async consumeQuotas(items: readonly QuotaItem[]): Promise<QuotasResult> {
    const list = quotaItemsArg(items);
    return this.#tx((): QuotasResult => {
      const span = WINDOW_MS['utc-day'];
      const winId = Math.floor(this.#now() / span);
      const used = list.map((it) => this.#first<{ used: number }>(
        'SELECT used FROM quotas WHERE key = ? AND win = ? AND win_id = ?', it.key, 'utc-day', winId)?.used ?? 0);
      for (let i = 0; i < list.length; i++) {
        const it = list[i]!;
        const u = used[i]!;
        if (it.limit !== null && u + it.amount > it.limit) return { allowed: false, index: i, used: u, limit: it.limit };
      }
      const out: number[] = [];
      for (let i = 0; i < list.length; i++) {
        const it = list[i]!;
        const u = used[i]!;
        if (it.amount === 0) { out.push(u); continue; }
        const next = it.limit === null ? Math.min(Number.MAX_SAFE_INTEGER, u + it.amount) : u + it.amount;
        this.#sql.exec(`INSERT INTO quotas (key, win, win_id, used, expires_at) VALUES (?, ?, ?, ?, ?)
          ON CONFLICT (key, win, win_id) DO UPDATE SET used = excluded.used`, it.key, 'utc-day', winId, next, (winId + 1) * span);
        out.push(next);
      }
      return { allowed: true, used: out };
    });
  }

  // ----- idempotency (keyed by the key alone; a different tool or fingerprint is a mismatch) -----

  async idemBegin(key: string, tool: string, fingerprint: string): Promise<IdemBeginResult> {
    S512(key, 'key');
    S512(tool, 'tool');
    S512(fingerprint, 'fingerprint');
    return this.#tx((): IdemBeginResult => {
      const t = this.#now();
      const r = this.#first<{ tool: string; fingerprint: string; state: string; result_json: string | null; expires_at: number }>(
        'SELECT tool, fingerprint, state, result_json, expires_at FROM idem WHERE key = ?', key);
      if (r === undefined || r.expires_at <= t) {
        this.#sql.exec(`INSERT INTO idem (key, tool, fingerprint, state, result_json, expires_at) VALUES (?, ?, ?, 'in_progress', NULL, ?)
          ON CONFLICT (key) DO UPDATE SET tool = excluded.tool, fingerprint = excluded.fingerprint, state = excluded.state,
          result_json = NULL, expires_at = excluded.expires_at`, key, tool, fingerprint, t + IDEM_TTL_MS);
        return { state: 'new' };
      }
      if (r.tool !== tool || r.fingerprint !== fingerprint) return { state: 'mismatch' };
      if (r.state === 'done') return { state: 'done', resultJson: r.result_json ?? 'null' };
      if (r.state === 'unknown') return { state: 'unknown' };
      return { state: 'in_progress' };
    });
  }

  async idemFinish(key: string, outcome: 'done' | 'unknown' | 'failed', resultJson?: string): Promise<void> {
    S512(key, 'key');
    const o = oneOf(outcome, IDEM_OUTCOMES, 'outcome');
    if (o === 'done' || resultJson !== undefined) str(resultJson, 'resultJson', MAX_RESULT_JSON, true);
    this.#tx(() => {
      if (o === 'failed') this.#sql.exec('DELETE FROM idem WHERE key = ?', key);
      else if (o === 'done') this.#sql.exec(`UPDATE idem SET state = 'done', result_json = ? WHERE key = ?`, resultJson!, key);
      else this.#sql.exec(`UPDATE idem SET state = 'unknown' WHERE key = ?`, key);
    });
  }

  // ----- cache -----

  async cacheGet(key: CacheKey | ScopedCacheKey): Promise<string | null> {
    keyArg(key, isCacheKey, 'key');
    return this.#tx(() => {
      const e = this.#first<{ value: string; expires_at: number }>('SELECT value, expires_at FROM cache WHERE key = ?', key);
      if (e === undefined) return null;
      if (e.expires_at <= this.#now()) {
        this.#sql.exec('DELETE FROM cache WHERE key = ?', key);
        return null;
      }
      return e.value;
    });
  }

  async cachePut(key: CacheKey | ScopedCacheKey, value: string, ttlSec: number): Promise<void> {
    keyArg(key, isCacheKey, 'key');
    str(value, 'value', MAX_CACHE_VALUE, true);
    const ttl = positive(ttlSec, 'ttlSec');
    this.#tx(() => {
      this.#sql.exec(`INSERT INTO cache (key, value, expires_at) VALUES (?, ?, ?)
        ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at`,
      key, value, expiry(this.#now(), ttl * 1000, 'ttlSec'));
    });
  }

  async cacheDelete(key: CacheKey | ScopedCacheKey): Promise<void> {
    keyArg(key, isCacheKey, 'key');
    this.#tx(() => { this.#sql.exec('DELETE FROM cache WHERE key = ?', key); });
  }

  // ----- contact summary index -----

  async cardIndexGet(collection: string): Promise<CardIndexEntry[]> {
    S2048(collection, 'collection');
    return this.#tx(() => {
      // Entries stored for another collection are deleted on read.
      this.#sql.exec('DELETE FROM card_index WHERE collection != ?', collection);
      const entries = this.#rows<{ href: string; etag: string; summary_json: string }>(
        'SELECT href, etag, summary_json FROM card_index WHERE collection = ?', collection)
        .map((r): CardIndexEntry => ({ href: r.href, etag: r.etag, summaryJson: r.summary_json }));
      // JS code-unit order (SQLite's BINARY collation compares UTF-8 bytes, which differs for astral chars).
      return entries.sort((a, b) => (a.href < b.href ? -1 : a.href > b.href ? 1 : 0));
    });
  }

  async cardIndexApply(collection: string, upserts: CardIndexEntry[], deleteHrefs: string[]): Promise<void> {
    S2048(collection, 'collection');
    if (!Array.isArray(upserts) || !Array.isArray(deleteHrefs) || upserts.length + deleteHrefs.length > MAX_INDEX_OPS) {
      throw invalidArg('upserts/deleteHrefs');
    }
    const ups = upserts.map((u): CardIndexEntry => {
      const x = obj(u, 'upsert');
      return {
        href: S2048(x.href, 'upsert.href'), etag: S512(x.etag, 'upsert.etag'),
        summaryJson: str(x.summaryJson, 'upsert.summaryJson', MAX_SUMMARY_JSON),
      };
    });
    const dels = deleteHrefs.map((h) => S2048(h, 'deleteHref'));
    this.#tx(() => {
      this.#sql.exec('DELETE FROM card_index WHERE collection != ?', collection);
      for (const h of dels) this.#sql.exec('DELETE FROM card_index WHERE collection = ? AND href = ?', collection, h);
      for (const u of ups) {
        this.#sql.exec(`INSERT INTO card_index (collection, href, etag, summary_json) VALUES (?, ?, ?, ?)
          ON CONFLICT (collection, href) DO UPDATE SET etag = excluded.etag, summary_json = excluded.summary_json`,
        collection, u.href, u.etag, u.summaryJson);
      }
    });
  }

  // ----- audit (ids and decisions only; never content) -----

  async recordAudit(e: Omit<AuditEntry, 'at' | 'account'> & AccountArg): Promise<void> {
    const x = obj(e, 'audit');
    const cid = S512(x.cid, 'cid');
    const tool = S512(x.tool, 'tool');
    const outcome = x.outcome;
    if (typeof outcome !== 'string' || (outcome !== 'ok' && !Object.hasOwn(ERROR_MESSAGES, outcome))) throw invalidArg('outcome');
    if (!Array.isArray(x.targets) || x.targets.length > MAX_TARGETS) throw invalidArg('targets');
    const targets = x.targets.map((t) => S2048(t, 'targets[]'));
    const decision = x.decision === null ? null : str(x.decision, 'decision', MAX_DECISION);
    const account = optionalAccountArg(x.account);   // schema v4: NULL for the legacy alias (absent, null or 'icloud')
    this.#tx(() => {
      const t = this.#now();
      this.#pruneRetention(t);
      this.#sql.exec('INSERT INTO audit (at, cid, tool, outcome, targets, decision, account) VALUES (?, ?, ?, ?, ?, ?, ?)',
        t, cid, tool, outcome, JSON.stringify(targets), decision, account);
      // Storage bound: at most AUDIT_MAX_ROWS rows; the oldest beyond it are dropped (seq is the insertion order).
      this.#sql.exec('DELETE FROM audit WHERE seq <= (SELECT seq FROM audit ORDER BY seq DESC LIMIT 1 OFFSET ?)', AUDIT_MAX_ROWS);
    });
  }

  async listAudit(limit: number): Promise<AuditEntry[]> {
    if (num(limit, 'limit') > MAX_LIST_LIMIT) throw invalidArg('limit');
    return this.#tx(() => {
      this.#pruneRetention(this.#now());
      return this.#rows<{ at: number; cid: string; tool: string; outcome: string; targets: string; decision: string | null; account: string | null }>(
        'SELECT at, cid, tool, outcome, targets, decision, account FROM audit ORDER BY seq DESC LIMIT ?', limit)
        .map((r): AuditEntry => ({
          at: r.at, cid: r.cid, tool: r.tool, outcome: r.outcome as AuditEntry['outcome'],
          targets: JSON.parse(r.targets) as string[], decision: r.decision,
          // Schema v4: only a non-NULL account is reported, so a legacy entry is exactly as before.
          ...(typeof r.account === 'string' ? { account: r.account } : {}),
        }));
    });
  }

  /**
   * The paged, server-side filtered read of the audit trail (S3, GATEWAY-DESIGN decision 109; first and only caller the owner
   * panel's Activity page, src/auth/owner.ts, which falls back to listAudit while an object still runs older code). `seq` is the
   * audit table's insertion number (its INTEGER PRIMARY KEY), so "newest first" and "below beforeSeq" are exact and a row is
   * never seen twice or skipped between pages. One call examines at most 5,000 rows below `beforeSeq` and returns at most
   * `limit` matches, so its cost is bounded whatever the filter (the table holds at most LIMITS.auditMaxRows rows).
   * Every comparison is exact (substr and instr, never LIKE, which folds case and treats `_` as a wildcard). A tool column is
   * `<base>` or `<base>/<called>` (src/mcp/audit.ts); `tool` matches the whole column, the part before the first `/` or the
   * part after it. `account` `icloud` matches the NULL account. `outcome` is `ok`, `failed` (anything but ok) or one error code.
   */
  async auditQuery(filter: { tool: string | null; account: string | null; outcome: string | null }, beforeSeq: number | null,
    limit: number): Promise<{ rows: (AuditEntry & { seq: number })[]; scannedTo: number | null; scannedToAt: number | null }> {
    const AUDIT_SCAN_ROWS = 5000;
    const AUDIT_PAGE_MAX = 100;
    const f = obj(filter, 'filter');
    const proto = Object.getPrototypeOf(f) as unknown;
    if ((proto !== Object.prototype && proto !== null) || Object.keys(f).length !== 3
      || !Object.hasOwn(f, 'tool') || !Object.hasOwn(f, 'account') || !Object.hasOwn(f, 'outcome')) throw invalidArg('filter');
    const tool = f.tool === null ? null
      : keyArg<string>(f.tool, (v) => typeof v === 'string' && /^[a-z][a-z0-9_]{0,40}$/.test(v), 'filter.tool');
    const account = f.account === null ? null : accountArg(f.account, 'filter.account');
    const outcome = f.outcome === null ? null
      : keyArg<string>(f.outcome, (v) => typeof v === 'string' && (v === 'ok' || v === 'failed' || Object.hasOwn(ERROR_MESSAGES, v)), 'filter.outcome');
    if (beforeSeq !== null && !(Number.isSafeInteger(beforeSeq) && beforeSeq >= 1)) throw invalidArg('beforeSeq');
    if (!(Number.isSafeInteger(limit) && limit >= 1 && limit <= AUDIT_PAGE_MAX)) throw invalidArg('limit');
    const where: string[] = [];
    const binds: unknown[] = [];
    if (tool !== null) {
      where.push(`(tool = ? OR (instr(tool, '/') > 0 AND (substr(tool, 1, instr(tool, '/') - 1) = ? OR substr(tool, instr(tool, '/') + 1) = ?)))`);
      binds.push(tool, tool, tool);
    }
    if (account === 'icloud') where.push('account IS NULL');
    else if (account !== null) { where.push('account = ?'); binds.push(account); }
    if (outcome === 'ok') where.push(`outcome = 'ok'`);
    else if (outcome === 'failed') where.push(`outcome != 'ok'`);
    else if (outcome !== null) { where.push('outcome = ?'); binds.push(outcome); }
    type AuditRow = { seq: number; at: number; cid: string; tool: string; outcome: string; targets: string; decision: string | null; account: string | null };
    return this.#tx(() => {
      this.#pruneRetention(this.#now());
      const upper = beforeSeq ?? Number.MAX_SAFE_INTEGER;
      // The window is the (at most) 5,000 newest rows below `upper`; the filter runs over the window only.
      // One pass over the window: each row carries whether it matches (`hit`) and the window's lowest row number (`lo`); the
      // outer query keeps the matches and, once, the window's lowest row (so `lo` is known when nothing matches).
      const cond = where.length === 0 ? '1' : where.join(' AND ');
      const rowsAndLow = this.#rows<AuditRow & { hit: number; lo: number }>(
        `SELECT seq, at, cid, tool, outcome, targets, decision, account, hit, lo FROM
           (SELECT seq, at, cid, tool, outcome, targets, decision, account, CASE WHEN ${cond} THEN 1 ELSE 0 END AS hit, min(seq) OVER () AS lo FROM
             (SELECT seq, at, cid, tool, outcome, targets, decision, account FROM audit WHERE seq < ? ORDER BY seq DESC LIMIT ?))
         WHERE hit = 1 OR seq = lo ORDER BY seq DESC LIMIT ?`, ...binds, upper, AUDIT_SCAN_ROWS, limit + 1);
      const found = rowsAndLow.filter((r) => r.hit === 1).slice(0, limit);
      // The lowest row examined: the last match when the page filled up, else the lowest row of the window.
      const lowest = found.length === limit ? found[limit - 1]!.seq : (rowsAndLow[0]?.lo ?? null);
      // null once the oldest stored row was examined: nothing is left below `lowest`.
      const more = lowest !== null && this.#first<{ x: number }>('SELECT 1 AS x FROM audit WHERE seq < ? LIMIT 1', lowest) !== undefined;
      // The time of the row scannedTo names (it need not be a match), so the page can say how far back it searched.
      const scannedToAt = more ? (this.#first<{ at: number }>('SELECT at FROM audit WHERE seq = ?', lowest)?.at ?? null) : null;
      return {
        rows: found.map((r): AuditEntry & { seq: number } => ({
          seq: r.seq, at: r.at, cid: r.cid, tool: r.tool, outcome: r.outcome as AuditEntry['outcome'],
          targets: JSON.parse(r.targets) as string[], decision: r.decision,
          ...(typeof r.account === 'string' ? { account: r.account } : {}),
        })),
        scannedTo: more ? lowest : null,
        scannedToAt,
      };
    });
  }

  // ----- backups (previous ICS/VCF, kept 30 days) -----

  async putBackup(b: { cid: string; kind: BackupKind; target: string; op: 'update' | 'delete'; body: string } & AccountArg): Promise<number> {
    const x = obj(b, 'backup');
    const cid = S512(x.cid, 'cid');
    const kind = oneOf(x.kind, BACKUP_KINDS, 'kind');
    const target = S2048(x.target, 'target');
    const op = oneOf(x.op, BACKUP_OPS, 'op');
    const body = str(x.body, 'body', MAX_BACKUP_BODY, true);
    const account = optionalAccountArg(x.account);   // schema v4: NULL for the legacy alias (absent, null or 'icloud')
    const bytes = new TextEncoder().encode(body).byteLength;
    return this.#tx(() => {
      const t = this.#now();
      this.#pruneRetention(t);
      // Storage bound: refused when the stored bodies would exceed BACKUP_MAX_TOTAL_BYTES (the throw rolls this whole
      // transaction back, and the caller's write, which needs the backup, fails closed).
      if (this.#backupBytes() + bytes > BACKUP_MAX_TOTAL_BYTES) throw new Error('bridge-state: backup store full');
      // Ids come from a counter that never goes back, so a backup id is never reused.
      const id = this.#control().next_backup_id;
      this.#sql.exec('UPDATE control SET next_backup_id = ? WHERE id = 1', id + 1);
      this.#sql.exec('INSERT INTO backups (id, at, cid, kind, target, op, bytes, account) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        id, t, cid, kind, target, op, bytes, account);
      chunks(body, BACKUP_CHUNK_CHARS).forEach((data, idx) => {
        this.#sql.exec('INSERT INTO backup_chunks (backup_id, idx, data) VALUES (?, ?, ?)', id, idx, data);
      });
      return id;
    });
  }

  async listBackups(limit: number): Promise<BackupMeta[]> {
    if (num(limit, 'limit') > MAX_LIST_LIMIT) throw invalidArg('limit');
    return this.#tx(() => {
      this.#pruneRetention(this.#now());
      return this.#rows<BackupRow>('SELECT id, at, cid, kind, target, op, bytes, account FROM backups ORDER BY id DESC LIMIT ?', limit)
        .map(backupMetaOf);
    });
  }

  async getBackup(id: number): Promise<{ meta: BackupMeta; body: string } | null> {
    num(id, 'id');
    return this.#tx(() => {
      this.#pruneRetention(this.#now());
      const r = this.#first<BackupRow>('SELECT id, at, cid, kind, target, op, bytes, account FROM backups WHERE id = ?', id);
      if (r === undefined) return null;
      const body = this.#rows<{ data: string }>('SELECT data FROM backup_chunks WHERE backup_id = ? ORDER BY idx', id)
        .map((c) => c.data).join('');
      return { meta: backupMetaOf(r), body };
    });
  }

  // ----- auth-boundary review additions (2026-11-11) -----

  /** The HMAC key of stateless WebAuthn challenges (auth/passkey.ts): 32 random bytes, created on first use. */
  async getChallengeKey(): Promise<string> {
    return this.#tx(() => {
      const existing = this.#control().challenge_key;
      if (existing !== null) return existing;
      const b = new Uint8Array(32);
      crypto.getRandomValues(b);
      const key = b64urlEncode(b);
      this.#sql.exec('UPDATE control SET challenge_key = ? WHERE id = 1', key);
      return key;
    });
  }

  /**
   * Single use of something already verified (a WebAuthn challenge after its assertion verified, an owner form
   * token after its MAC checked): true exactly once per (kind, key) until the claim expires. There is no release.
   * Callers claim only after verification, so only the owner can create these rows.
   */
  async claimUse(kind: UseKind, key: string, ttlSec: number): Promise<boolean> {
    const ns = `use:${oneOf(kind, USE_KINDS, 'kind')}`;
    S512(key, 'key');
    const ttl = positive(ttlSec, 'ttlSec');
    return this.#tx(() => {
      const t = this.#now();
      const row = this.#first<{ expires_at: number }>('SELECT expires_at FROM claims WHERE ns = ? AND key = ?', ns, key);
      if (row !== undefined && row.expires_at > t) return false;
      this.#sql.exec(`INSERT INTO claims (ns, key, expires_at) VALUES (?, ?, ?)
        ON CONFLICT (ns, key) DO UPDATE SET expires_at = excluded.expires_at`, ns, key, expiry(t, ttl * 1000, 'ttlSec'));
      return true;
    });
  }

  /**
   * Consumes the connect arming (always cleared, live or expired). When it was live, also issues the stamp the
   * new grant records: strictly above the current grantsNotBefore, from the same clock.
   */
  async takeConnectArmForGrant(): Promise<ConnectArmTake> {
    return this.#tx((): ConnectArmTake => {
      const c = this.#control();
      this.#sql.exec('UPDATE control SET connect_armed_until = NULL WHERE id = 1');
      if (c.connect_armed_until === null || !(c.connect_armed_until > this.#now())) return { armed: false };
      const grantedAt = this.#nextGrantClock(c);
      this.#sql.exec('UPDATE control SET grant_clock = ? WHERE id = 1', grantedAt);
      return { armed: true, grantedAt };
    });
  }

  /** Revoke-all / client rotation: every grant stamped so far becomes invalid, at once and everywhere. */
  async advanceGrantsNotBefore(): Promise<number> {
    return this.#tx(() => this.#advanceEpoch());
  }

  // ----- storage-bounds review addition (2026-11-11) -----

  /** What the object holds against its storage bounds (shown on the owner page). Prunes expired rows first. */
  async storageStats(): Promise<StorageStats> {
    return this.#tx((): StorageStats => {
      this.#pruneRetention(this.#now());
      const audit = this.#first<{ n: number }>('SELECT count(*) AS n FROM audit')!.n;
      const backups = this.#first<{ n: number }>('SELECT count(*) AS n FROM backups')!.n;
      const schema = readSchemaMeta(this.#sql);
      return {
        auditRows: audit, auditMaxRows: AUDIT_MAX_ROWS, backups, backupBytes: this.#backupBytes(), backupMaxBytes: BACKUP_MAX_TOTAL_BYTES,
        schemaVersion: schema.version, minReader: schema.minReader, codeVersion: MIGRATIONS.length,
      };
    });
  }

  // ----- linked work mail accounts (§14) -----

  async linkedGet(provider: LinkedProviderKey): Promise<LinkedAccountRecord | null> {
    const p = oneOf(provider, LINKED_PROVIDER_KEYS, 'provider');
    return this.#tx(() => {
      const r = this.#first<LinkedRow>('SELECT * FROM linked_accounts WHERE provider = ?', p);
      return r === undefined ? null : { ...linkedInfoOf(r), sealed: r.sealed };
    });
  }

  async linkedPut(provider: LinkedProviderKey, address: string, sealed: string): Promise<LinkedAccountInfo> {
    const p = oneOf(provider, LINKED_PROVIDER_KEYS, 'provider');
    const a = str(address, 'address', MAX_ADDRESS);
    if (typeof sealed !== 'string' || !SEALED_RE.test(sealed)) throw invalidArg('sealed');
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    const linkId = b64urlEncode(b);
    return this.#tx(() => {
      const t = this.#now();
      this.#sql.exec(`INSERT INTO linked_accounts (provider, address, sealed, link_id, linked_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT (provider) DO UPDATE SET address = excluded.address, sealed = excluded.sealed, link_id = excluded.link_id,
        linked_at = excluded.linked_at, updated_at = excluded.updated_at`, p, a, sealed, linkId, t, t);
      return { provider: p, address: a, linkId, linkedAt: t, updatedAt: t };
    });
  }

  async linkedRotate(provider: LinkedProviderKey, linkId: string, sealed: string): Promise<boolean> {
    const p = oneOf(provider, LINKED_PROVIDER_KEYS, 'provider');
    if (typeof linkId !== 'string' || !LINK_ID_RE.test(linkId)) throw invalidArg('linkId');
    if (typeof sealed !== 'string' || !SEALED_RE.test(sealed)) throw invalidArg('sealed');
    return this.#tx(() => {
      const r = this.#first<LinkedRow>('SELECT link_id FROM linked_accounts WHERE provider = ?', p);
      if (r === undefined || r.link_id !== linkId) return false;
      this.#sql.exec('UPDATE linked_accounts SET sealed = ?, updated_at = ? WHERE provider = ?', sealed, this.#now(), p);
      return true;
    });
  }

  async linkedDelete(provider: LinkedProviderKey): Promise<boolean> {
    const p = oneOf(provider, LINKED_PROVIDER_KEYS, 'provider');
    return this.#tx(() => {
      const existed = this.#first<{ n: number }>('SELECT count(*) AS n FROM linked_accounts WHERE provider = ?', p)!.n > 0;
      this.#sql.exec('DELETE FROM linked_accounts WHERE provider = ?', p);
      return existed;
    });
  }

  async linkedList(): Promise<LinkedAccountInfo[]> {
    return this.#tx(() => {
      const rows = this.#rows<LinkedRow>('SELECT * FROM linked_accounts');
      return LINKED_PROVIDER_KEYS.flatMap((p) => rows.filter((r) => r.provider === p).map(linkedInfoOf));
    });
  }

  // ----- schema v4: per-account circuits and health (GATEWAY-DESIGN §13.1, §14; no caller before D4b, SEC-105) -----
  // `icloud` is the legacy alias (§13.5): its breaker is today's, in `control`, read and written with exactly the SQL of
  // checkCircuit / noteAppleAuth / resetCircuit, so the old and new methods are interchangeable for it. Its `circuits`
  // row holds only the health columns (its open / failures / opened_at / fp there stay 0 / 0 / NULL / NULL, never read).
  // HEALTH ONLY: the `icloud` row's open / failures / opened_at / fp columns always look like a closed breaker, because
  // icloud's real breaker lives in the `control` row; any future code that scans the whole `circuits` table must
  // special-case `icloud` (read its breaker from `control`, as healthFor and checkCircuitFor do).

  #circuitRow(account: string): CircuitRow | undefined {
    return this.#first<CircuitRow>('SELECT * FROM circuits WHERE account = ?', account);
  }

  /** Storage bound: a new `circuits` row for an account other than icloud is refused once MAX_CIRCUIT_ROWS - 1 exist. */
  #circuitRoom(account: string): void {
    if (account === LEGACY_STORAGE_ACCOUNT) return;
    const n = this.#first<{ n: number }>('SELECT count(*) AS n FROM circuits WHERE account != ?', LEGACY_STORAGE_ACCOUNT)!.n;
    if (n >= MAX_CIRCUIT_ROWS - 1) throw new Error('bridge-state: circuit store full');
  }

  async checkCircuitFor(account: string, fingerprint: string): Promise<CircuitState> {
    const a = accountArg(account);
    const fp = S512(fingerprint, 'fingerprint');
    return this.#tx(() => {
      if (a === LEGACY_STORAGE_ACCOUNT) {
        // checkCircuit, unchanged.
        const c = this.#control();
        if (c.circuit_open === 1 && fp !== c.circuit_fp) {
          this.#sql.exec(`UPDATE control SET circuit_open = 0, circuit_failures = 0, circuit_opened_at = NULL, circuit_fp = ? WHERE id = 1`, fp);
          return { ...CLOSED };
        }
        return circuitOf(c);
      }
      const r = this.#circuitRow(a);
      if (r === undefined) return { ...CLOSED };   // no row: closed, and nothing is written
      if (r.open === 1 && fp !== r.fp) {
        this.#sql.exec('UPDATE circuits SET open = 0, failures = 0, opened_at = NULL, fp = ? WHERE account = ?', fp, a);
        return { ...CLOSED };
      }
      return circuitRowOf(r);
    });
  }

  async noteAuthFor(account: string, outcome: 'ok' | 'failed' | 'app_rejected', fingerprint: string): Promise<CircuitState> {
    const a = accountArg(account);
    const oa = oneOf(outcome, ['ok', 'failed', 'app_rejected'] as const, 'outcome');
    const fp = S512(fingerprint, 'fingerprint');
    return this.#tx(() => {
      const t = this.#now();
      const row = this.#circuitRow(a);
      if (row === undefined) this.#circuitRoom(a);
      if (oa === 'app_rejected') {
        // S2 fix pass: the provider refused the panel app's client credentials. Health only (lastErrorCode and lastErrorAt):
        // the breaker, its fingerprint and lastOkAt are untouched; a new row starts closed with no fingerprint.
        this.#sql.exec(`INSERT INTO circuits (account, open, failures, opened_at, fp, last_ok_at, last_error_code, last_error_at)
          VALUES (?, 0, 0, NULL, NULL, NULL, ?, ?) ON CONFLICT (account) DO UPDATE SET last_error_code = excluded.last_error_code,
          last_error_at = excluded.last_error_at`, a, 'app_credentials_rejected', t);
        if (a === LEGACY_STORAGE_ACCOUNT) return circuitOf(this.#control());
        return row === undefined ? { ...CLOSED } : circuitRowOf(row);
      }
      const o: 'ok' | 'failed' = oa;
      const okAt = o === 'ok' ? t : null;
      const errorCode = o === 'failed' ? AUTH_FAILED_CODE : null;
      const errorAt = o === 'failed' ? t : null;
      // The health columns keep their earlier values unless this outcome sets them.
      const health = `last_ok_at = coalesce(excluded.last_ok_at, circuits.last_ok_at),
        last_error_code = coalesce(excluded.last_error_code, circuits.last_error_code),
        last_error_at = coalesce(excluded.last_error_at, circuits.last_error_at)`;
      if (a === LEGACY_STORAGE_ACCOUNT) {
        // noteAppleAuth's breaker update on the control row, unchanged.
        const c = this.#control();
        const next = breakerAfter(circuitOf(c), c.circuit_fp, o, fp, t);
        this.#sql.exec(`UPDATE control SET circuit_open = ?, circuit_failures = ?, circuit_opened_at = ?, circuit_fp = ? WHERE id = 1`,
          next.open ? 1 : 0, next.consecutiveFailures, next.openedAt, fp);
        this.#sql.exec(`INSERT INTO circuits (account, open, failures, opened_at, fp, last_ok_at, last_error_code, last_error_at)
          VALUES (?, 0, 0, NULL, NULL, ?, ?, ?) ON CONFLICT (account) DO UPDATE SET ${health}`, a, okAt, errorCode, errorAt);
        return next;
      }
      const next = breakerAfter(row === undefined ? CLOSED : circuitRowOf(row), row?.fp ?? null, o, fp, t);
      this.#sql.exec(`INSERT INTO circuits (account, open, failures, opened_at, fp, last_ok_at, last_error_code, last_error_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (account) DO UPDATE SET open = excluded.open, failures = excluded.failures,
        opened_at = excluded.opened_at, fp = excluded.fp, ${health}`,
      a, next.open ? 1 : 0, next.consecutiveFailures, next.openedAt, fp, okAt, errorCode, errorAt);
      return next;
    });
  }

  async resetCircuitFor(account: string): Promise<void> {
    const a = accountArg(account);
    this.#tx(() => {
      // resetCircuit, unchanged, for icloud; otherwise the same on the account's row (fingerprint and health kept).
      if (a === LEGACY_STORAGE_ACCOUNT) this.#sql.exec('UPDATE control SET circuit_open = 0, circuit_failures = 0, circuit_opened_at = NULL WHERE id = 1');
      else this.#sql.exec('UPDATE circuits SET open = 0, failures = 0, opened_at = NULL WHERE account = ?', a);
    });
  }

  async healthFor(accounts: readonly string[]): Promise<AccountHealth[]> {
    const list = accountsArg(accounts);
    return this.#tx(() => list.map((a): AccountHealth => {
      const r = this.#circuitRow(a);
      const circuit = a === LEGACY_STORAGE_ACCOUNT ? circuitOf(this.#control()) : (r === undefined ? { ...CLOSED } : circuitRowOf(r));
      return {
        account: a, circuit, lastOkAt: r?.last_ok_at ?? null,
        lastErrorCode: (r?.last_error_code ?? null) as AccountHealth['lastErrorCode'], lastErrorAt: r?.last_error_at ?? null,
      };
    }));
  }

  // ----- schema v4: per-account OAuth links (GATEWAY-DESIGN §8.6, §13.1; `linked_accounts` is never read or written here) -----

  async linkGet(account: string): Promise<LinkRecord | null> {
    const a = linkAccountArg(account);
    return this.#tx(() => {
      const r = this.#first<LinkRow>('SELECT * FROM links WHERE account = ?', a);
      return r === undefined ? null : { ...linkInfoOf(r), sealed: r.sealed };
    });
  }

  async linkPut(account: string, provider: LinkProvider, address: string, sealed: string, scopes: string[]): Promise<LinkInfo> {
    const a = linkAccountArg(account);
    const p = oneOf(provider, LINK_PROVIDERS, 'provider');
    const addr = str(address, 'address', MAX_ADDRESS);
    const s = sealedArg(sealed);
    const sc = scopesArg(scopes);
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    const linkId = b64urlEncode(b);
    return this.#tx(() => {
      const t = this.#now();
      // Storage bound: linking a new account is refused once MAX_LINK_ROWS accounts are linked (a re-link always fits).
      if (this.#first('SELECT 1 AS x FROM links WHERE account = ?', a) === undefined
        && this.#first<{ n: number }>('SELECT count(*) AS n FROM links')!.n >= MAX_LINK_ROWS) throw new Error('bridge-state: link store full');
      this.#sql.exec(`INSERT INTO links (account, provider, address, sealed, link_id, scopes, linked_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (account) DO UPDATE SET provider = excluded.provider, address = excluded.address, sealed = excluded.sealed,
        link_id = excluded.link_id, scopes = excluded.scopes, linked_at = excluded.linked_at, updated_at = excluded.updated_at`,
      a, p, addr, s, linkId, JSON.stringify(sc), t, t);
      return { account: a, provider: p, address: addr, linkId, scopes: sc, linkedAt: t, updatedAt: t };
    });
  }

  async linkRotate(account: string, linkId: string, sealed: string): Promise<boolean> {
    const a = linkAccountArg(account);
    const id = linkIdArg(linkId);
    const s = sealedArg(sealed);
    return this.#tx(() => {
      const r = this.#first<{ link_id: string }>('SELECT link_id FROM links WHERE account = ?', a);
      if (r === undefined || r.link_id !== id) return false;
      this.#sql.exec('UPDATE links SET sealed = ?, updated_at = ? WHERE account = ?', s, this.#now(), a);
      return true;
    });
  }

  async linkDelete(account: string, linkId?: string): Promise<boolean> {
    const a = linkAccountArg(account);
    const id = linkId === undefined ? null : linkIdArg(linkId);
    return this.#tx(() => {
      const r = this.#first<{ link_id: string }>('SELECT link_id FROM links WHERE account = ?', a);
      // With a linkId, only that link: a refusal that arrives late never deletes a newer re-link.
      if (r === undefined || (id !== null && r.link_id !== id)) return false;
      this.#sql.exec('DELETE FROM links WHERE account = ?', a);
      return true;
    });
  }

  async linkList(): Promise<LinkInfo[]> {
    return this.#tx(() => this.#rows<LinkRow>('SELECT * FROM links ORDER BY account').map(linkInfoOf));
  }

  // ----- schema v4: per-account contact index (`card_index2`; `icloud` keeps today's `card_index`, §13.5) -----

  async cardIndex2Get(account: string, collection: string): Promise<CardIndexEntry[]> {
    const a = accountArg(account);
    S2048(collection, 'collection');
    return this.#tx(() => {
      let rows: IndexRow[];
      if (a === LEGACY_STORAGE_ACCOUNT) {
        // cardIndexGet, unchanged: entries stored for another collection are deleted on read.
        this.#sql.exec('DELETE FROM card_index WHERE collection != ?', collection);
        rows = this.#rows<IndexRow>('SELECT href, etag, summary_json FROM card_index WHERE collection = ?', collection);
      } else {
        // The same, for this account's rows only.
        this.#sql.exec('DELETE FROM card_index2 WHERE account = ? AND collection != ?', a, collection);
        rows = this.#rows<IndexRow>('SELECT href, etag, summary_json FROM card_index2 WHERE account = ? AND collection = ?', a, collection);
      }
      const entries = rows.map((r): CardIndexEntry => ({ href: r.href, etag: r.etag, summaryJson: r.summary_json }));
      // JS code-unit order (SQLite's BINARY collation compares UTF-8 bytes, which differs for astral chars).
      return entries.sort((x, y) => (x.href < y.href ? -1 : x.href > y.href ? 1 : 0));
    });
  }

  async cardIndex2Apply(account: string, collection: string, upserts: CardIndexEntry[], deleteHrefs: string[]): Promise<void> {
    const a = accountArg(account);
    S2048(collection, 'collection');
    // Validated BEFORE delegating: the new method is strict for every account (icloud included); cardIndexApply is unchanged.
    const { ups, dels } = cardIndexOpsArg(upserts, deleteHrefs);
    this.#tx(() => {
      if (a === LEGACY_STORAGE_ACCOUNT) {
        // cardIndexApply, unchanged.
        this.#sql.exec('DELETE FROM card_index WHERE collection != ?', collection);
        for (const h of dels) this.#sql.exec('DELETE FROM card_index WHERE collection = ? AND href = ?', collection, h);
        for (const u of ups) {
          this.#sql.exec(`INSERT INTO card_index (collection, href, etag, summary_json) VALUES (?, ?, ?, ?)
            ON CONFLICT (collection, href) DO UPDATE SET etag = excluded.etag, summary_json = excluded.summary_json`,
          collection, u.href, u.etag, u.summaryJson);
        }
        return;
      }
      // Storage bound: an account with no rows yet is refused once MAX_INDEX_ACCOUNTS other accounts hold rows; an account that
      // holds rows always fits, and one whose rows were all deleted has freed its place. Rows per account are unbounded.
      if (this.#first('SELECT 1 AS x FROM card_index2 WHERE account = ? LIMIT 1', a) === undefined
        && this.#first<{ n: number }>('SELECT count(*) AS n FROM (SELECT DISTINCT account FROM card_index2 WHERE account != ? LIMIT ?)',
          a, MAX_INDEX_ACCOUNTS)!.n >= MAX_INDEX_ACCOUNTS) throw new Error('bridge-state: contact index store full');
      this.#sql.exec('DELETE FROM card_index2 WHERE account = ? AND collection != ?', a, collection);
      for (const h of dels) this.#sql.exec('DELETE FROM card_index2 WHERE account = ? AND collection = ? AND href = ?', a, collection, h);
      for (const u of ups) {
        this.#sql.exec(`INSERT INTO card_index2 (account, collection, href, etag, summary_json) VALUES (?, ?, ?, ?, ?)
          ON CONFLICT (account, collection, href) DO UPDATE SET etag = excluded.etag, summary_json = excluded.summary_json`,
        a, collection, u.href, u.etag, u.summaryJson);
      }
    });
  }

  // ----- schema v4 `cursors`: paging state bound to (grant, tool, query hash); no caller yet (GATEWAY-DESIGN §13.4) -----

  async cursorPut(grant: string, tool: string, qhash: string, state: string): Promise<string> {
    const g = S512(grant, 'grant');
    const tl = S512(tool, 'tool');
    const q = S512(qhash, 'qhash');
    const s = str(state, 'state', MAX_CURSOR_STATE);
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    const handle = b64urlEncode(b);
    this.#tx(() => {
      this.#sql.exec('INSERT INTO cursors (handle, grant_id, tool, qhash, state, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
        handle, g, tl, q, s, expiry(this.#now(), CURSOR_TTL_MS, 'expiry'));
      // Storage bound: at most MAX_CURSOR_ROWS rows; the oldest (earliest expiry, then insertion order) beyond it are evicted,
      // never the row just written.
      const n = this.#first<{ n: number }>('SELECT count(*) AS n FROM cursors')!.n;
      if (n > MAX_CURSOR_ROWS) {
        this.#sql.exec('DELETE FROM cursors WHERE rowid IN (SELECT rowid FROM cursors WHERE handle != ? ORDER BY expires_at, rowid LIMIT ?)',
          handle, n - MAX_CURSOR_ROWS);
      }
    });
    return handle;
  }

  /** The stored state, or null: absent, expired, or bound to another grant, tool or query hash (not told apart). Does not consume. */
  async cursorTake(handle: string, grant: string, tool: string, qhash: string): Promise<string | null> {
    const h = S512(handle, 'handle');
    const g = S512(grant, 'grant');
    const tl = S512(tool, 'tool');
    const q = S512(qhash, 'qhash');
    return this.#tx(() => {
      const r = this.#first<{ state: string }>(
        'SELECT state FROM cursors WHERE handle = ? AND grant_id = ? AND tool = ? AND qhash = ? AND expires_at > ?', h, g, tl, q, this.#now());
      return r === undefined ? null : r.state;
    });
  }

  // ----- schema v4 `grant_views`: a grant's computed view per config hash; no caller yet (first caller D7a) -----

  /** Upserts the view of (grant, configHash); bounds: 8 rows per grant, 1,024 in total (oldest evicted, never this row). */
  async grantViewPut(grant: string, configHash: string, view: string): Promise<void> {
    const g = keyArg<string>(grant, (x) => typeof x === 'string' && GRANT_VIEW_GRANT_RE.test(x), 'grant');
    const h = keyArg<string>(configHash, (x) => typeof x === 'string' && GRANT_VIEW_HASH_RE.test(x), 'configHash');
    const v = str(view, 'view', MAX_GRANT_VIEW);
    try {
      JSON.parse(v);
    } catch {
      throw invalidArg('view');
    }
    this.#tx(() => {
      const t = this.#now();
      this.#sql.exec(`INSERT INTO grant_views (grant_id, config_hash, view_json, computed_at) VALUES (?, ?, ?, ?)
        ON CONFLICT (grant_id, config_hash) DO UPDATE SET view_json = excluded.view_json, computed_at = excluded.computed_at`, g, h, v, t);
      const mine = this.#first<{ n: number }>('SELECT count(*) AS n FROM grant_views WHERE grant_id = ?', g)!.n;
      if (mine > MAX_GRANT_VIEWS_PER_GRANT) {
        this.#sql.exec(`DELETE FROM grant_views WHERE rowid IN (SELECT rowid FROM grant_views WHERE grant_id = ? AND config_hash != ?
          ORDER BY computed_at, rowid LIMIT ?)`, g, h, mine - MAX_GRANT_VIEWS_PER_GRANT);
      }
      const all = this.#first<{ n: number }>('SELECT count(*) AS n FROM grant_views')!.n;
      if (all > MAX_GRANT_VIEW_ROWS) {
        this.#sql.exec(`DELETE FROM grant_views WHERE rowid IN (SELECT rowid FROM grant_views WHERE NOT (grant_id = ? AND config_hash = ?)
          ORDER BY computed_at, rowid LIMIT ?)`, g, h, all - MAX_GRANT_VIEW_ROWS);
      }
    });
  }

  /** The view of (grant, configHash), or with a null hash the grant's most recent one; null when none. Refreshes `at`. */
  async grantViewGet(grant: string, configHash: string | null): Promise<{ configHash: string; view: string; at: number } | null> {
    const g = keyArg<string>(grant, (x) => typeof x === 'string' && GRANT_VIEW_GRANT_RE.test(x), 'grant');
    const h = configHash === null ? null : keyArg<string>(configHash, (x) => typeof x === 'string' && GRANT_VIEW_HASH_RE.test(x), 'configHash');
    return this.#tx(() => {
      const r = h === null
        ? this.#first<{ config_hash: string; view_json: string }>(
          'SELECT config_hash, view_json FROM grant_views WHERE grant_id = ? ORDER BY computed_at DESC, rowid DESC LIMIT 1', g)
        : this.#first<{ config_hash: string; view_json: string }>(
          'SELECT config_hash, view_json FROM grant_views WHERE grant_id = ? AND config_hash = ?', g, h);
      if (r === undefined) return null;
      const t = this.#now();
      this.#sql.exec('UPDATE grant_views SET computed_at = ? WHERE grant_id = ? AND config_hash = ?', t, g, r.config_hash);
      return { configHash: r.config_hash, view: r.view_json, at: t };
    });
  }

  // ----- schema v6 `settings_revs`: the owner's settings document (Run 2 S1a; no caller yet, first callers S1b) -----
  // One row per revision; the head is the highest rev (0 when nothing was ever written). Revisions are numbered head + 1 by a
  // compare-and-set on the head, so they are consecutive; the newest MAX_SETTINGS_REVS are kept. The document is opaque here.

  /** The head revision number (0 when nothing was ever written). */
  #settingsRev(): number {
    return this.#first<{ rev: number | null }>('SELECT max(rev) AS rev FROM settings_revs')!.rev ?? 0;
  }

  async settingsGet(knownRev: number): Promise<SettingsGetResult> {
    const known = intArg(knownRev, 'knownRev', -1);
    return this.#tx((): SettingsGetResult => {
      const rev = this.#settingsRev();
      if (rev === known) return { rev, unchanged: true };
      const r = this.#first<{ rev: number; at: number; doc: string }>('SELECT rev, at, doc FROM settings_revs WHERE rev = ?', rev);
      return r === undefined ? { rev: 0, at: 0, doc: '' } : { rev: r.rev, at: r.at, doc: r.doc };
    });
  }

  async settingsApply(expectRev: number, doc: string, summary: string, undoOf: number | null): Promise<SettingsApplyResult> {
    const expected = intArg(expectRev, 'expectRev', 0);
    const d = settingsDocArg(doc);
    const s = summaryArg(summary);
    const u = undoOf === null ? null : intArg(undoOf, 'undoOf', 1);
    return this.#tx((): SettingsApplyResult => {
      const head = this.#settingsRev();
      if (head !== expected) return { ok: false, rev: head };
      // An undo names a revision that is still kept (checked after the compare-and-set, so a stale caller sees the conflict).
      if (u !== null && this.#first('SELECT 1 AS x FROM settings_revs WHERE rev = ?', u) === undefined) throw invalidArg('undoOf');
      const rev = head + 1;
      const at = this.#now();
      this.#sql.exec('INSERT INTO settings_revs (rev, at, doc, summary, undo_of) VALUES (?, ?, ?, ?, ?)', rev, at, d, s, u);
      // Storage bound: the newest MAX_SETTINGS_REVS rows are kept; older ones go in this same transaction.
      this.#sql.exec('DELETE FROM settings_revs WHERE rev <= (SELECT rev FROM settings_revs ORDER BY rev DESC LIMIT 1 OFFSET ?)', MAX_SETTINGS_REVS);
      return { ok: true, rev, at };
    });
  }

  async settingsHistory(limit: number, beforeRev: number | null): Promise<SettingsHistoryEntry[]> {
    const n = intArg(limit, 'limit', 1);
    if (n > MAX_SETTINGS_REVS) throw invalidArg('limit');
    const before = beforeRev === null ? null : intArg(beforeRev, 'beforeRev', 0);
    return this.#tx(() => {
      // `bytes`: the stored document's UTF-8 length (the store's text encoding), without reading the document out.
      const cols = 'SELECT rev, at, summary, undo_of, length(CAST(doc AS BLOB)) AS bytes FROM settings_revs';
      const rows = before === null
        ? this.#rows<{ rev: number; at: number; summary: string; undo_of: number | null; bytes: number }>(`${cols} ORDER BY rev DESC LIMIT ?`, n)
        : this.#rows<{ rev: number; at: number; summary: string; undo_of: number | null; bytes: number }>(
          `${cols} WHERE rev < ? ORDER BY rev DESC LIMIT ?`, before, n);
      return rows.map((r): SettingsHistoryEntry => ({ rev: r.rev, at: r.at, summary: r.summary, undoOf: r.undo_of, bytes: r.bytes }));
    });
  }

  async settingsRevision(rev: number): Promise<SettingsRevision | null> {
    const v = intArg(rev, 'rev', 0);
    return this.#tx(() => {
      const r = this.#first<{ rev: number; at: number; doc: string; summary: string; undo_of: number | null }>(
        'SELECT rev, at, doc, summary, undo_of FROM settings_revs WHERE rev = ?', v);
      return r === undefined ? null : { rev: r.rev, at: r.at, doc: r.doc, summary: r.summary, undoOf: r.undo_of };
    });
  }

  // ----- schema v6 `sealed_secrets`: panel-entered secrets, stored only sealed (Run 2 S1a; no caller yet, first callers S1b) -----
  // The object never opens a value and never lists one; at most MAX_SEALED_SECRET_ROWS rows.

  async secretPut(name: string, sealed: string): Promise<SealedSecretInfo> {
    const n = secretNameArg(name);
    const s = sealedSecretArg(sealed);
    return this.#tx((): SealedSecretInfo => {
      // Storage bound: a new name is refused once MAX_SEALED_SECRET_ROWS rows exist (replacing an existing name always fits).
      if (this.#first('SELECT 1 AS x FROM sealed_secrets WHERE name = ?', n) === undefined
        && this.#first<{ n: number }>('SELECT count(*) AS n FROM sealed_secrets')!.n >= MAX_SEALED_SECRET_ROWS) throw new Error('bridge-state: secret store full');
      const at = this.#now();
      this.#sql.exec(`INSERT INTO sealed_secrets (name, sealed, at) VALUES (?, ?, ?)
        ON CONFLICT (name) DO UPDATE SET sealed = excluded.sealed, at = excluded.at`, n, s, at);
      return { name: n, at };
    });
  }

  async secretGet(name: string): Promise<{ sealed: string; at: number } | null> {
    const n = secretNameArg(name);
    return this.#tx(() => {
      const r = this.#first<{ sealed: string; at: number }>('SELECT sealed, at FROM sealed_secrets WHERE name = ?', n);
      return r === undefined ? null : { sealed: r.sealed, at: r.at };
    });
  }

  async secretDelete(name: string): Promise<boolean> {
    const n = secretNameArg(name);
    return this.#tx(() => {
      if (this.#first('SELECT 1 AS x FROM sealed_secrets WHERE name = ?', n) === undefined) return false;
      this.#sql.exec('DELETE FROM sealed_secrets WHERE name = ?', n);
      return true;
    });
  }

  /** Names and times only, ordered by name; never a sealed value. */
  async secretList(): Promise<SealedSecretInfo[]> {
    return this.#tx(() => this.#rows<{ name: string; at: number }>('SELECT name, at FROM sealed_secrets ORDER BY name')
      .map((r): SealedSecretInfo => ({ name: r.name, at: r.at })));
  }

  // ----- schema v6 additions over the v4 per-account rows (Run 2 S1a; no caller yet, first callers S1b) -----

  /**
   * Deletes everything stored for one account other than `icloud` (refused: its rows are the live legacy ones), in ONE
   * transaction: its `links` row, its `circuits` row, its `card_index2` rows, its quota rows (the per-day `<action>@a:<account>`
   * keys and the per-minute `imap-logins@a:<account>` key, state-keys accountQuotaKeys) and its cache rows (`c:<account>:…`,
   * state-keys accountCachePrefix), its idempotency rows (`<tool>:<account>:<key>`, so a re-created id never replays the old
   * account's stored result) and its sealed secrets (`acct:<account>` and `acct:<account>:…`, exact, so `acct:work2` is not
   * `work`'s). Audit and backup rows (history), leases and paging cursors are kept.
   * Returns how many rows of each kind were deleted.
   */
  async accountPurge(account: string): Promise<AccountPurgeCounts> {
    const a = linkAccountArg(account);
    const quotaKeys = accountQuotaKeys(a);
    const prefix = accountCachePrefix(a);
    const inKeys = `key IN (${quotaKeys.map(() => '?').join(', ')})`;
    // Two bindings, both the account id. `key` starts with `<tool>:<account>:` (exact, case-sensitive; no LIKE).
    const idemOfAccount = `substr(key, 1, length(tool) + length(?) + 2) = tool || ':' || ? || ':'`;
    // Sealed secrets are `acct:<account>` or `acct:<account>:<more>`: the name equals the first or starts with the second (the
    // `:` after the id keeps `work` from matching `work2`; a config account id holds no `:`). Three bindings, the account id.
    const secretsOfAccount = `(name = 'acct:' || ? OR substr(name, 1, length(?) + 6) = 'acct:' || ? || ':')`;
    return this.#tx((): AccountPurgeCounts => {
      const count = (q: string, ...b: unknown[]): number => this.#first<{ n: number }>(q, ...b)!.n;
      const out: AccountPurgeCounts = {
        links: count('SELECT count(*) AS n FROM links WHERE account = ?', a),
        circuits: count('SELECT count(*) AS n FROM circuits WHERE account = ?', a),
        index: count('SELECT count(*) AS n FROM card_index2 WHERE account = ?', a),
        quotas: count(`SELECT count(*) AS n FROM quotas WHERE ${inKeys}`, ...quotaKeys),
        // substr, not LIKE: exact and case-sensitive (LIKE folds ASCII case and treats `_` as a wildcard).
        cache: count('SELECT count(*) AS n FROM cache WHERE substr(key, 1, ?) = ?', prefix.length, prefix),
        // An idempotency key is `<tool>:<account>:<key>` for another account and `<tool>:<key>` for `icloud` (idemKeyFor); the
        // client key (/^[A-Za-z0-9_-]{8,64}$/), the account id and the tool name hold no `:`, so the row's own tool column and
        // an exact prefix compare match this account's rows and no other (an `icloud` key cannot start with `<account>:`).
        idempotency: count(`SELECT count(*) AS n FROM idem WHERE ${idemOfAccount}`, a, a),
        secrets: count(`SELECT count(*) AS n FROM sealed_secrets WHERE ${secretsOfAccount}`, a, a, a),
      };
      this.#sql.exec('DELETE FROM links WHERE account = ?', a);
      this.#sql.exec('DELETE FROM circuits WHERE account = ?', a);
      this.#sql.exec('DELETE FROM card_index2 WHERE account = ?', a);
      this.#sql.exec(`DELETE FROM quotas WHERE ${inKeys}`, ...quotaKeys);
      this.#sql.exec('DELETE FROM cache WHERE substr(key, 1, ?) = ?', prefix.length, prefix);
      this.#sql.exec(`DELETE FROM idem WHERE ${idemOfAccount}`, a, a);
      this.#sql.exec(`DELETE FROM sealed_secrets WHERE ${secretsOfAccount}`, a, a, a);
      return out;
    });
  }

  /** Replaces the granted scopes of link `linkId` only while it is still the account's current link; false otherwise. */
  async linkScopesSet(account: string, linkId: string, scopes: string[]): Promise<boolean> {
    const a = linkAccountArg(account);
    const id = linkIdArg(linkId);
    const sc = denseScopesArg(scopes);
    return this.#tx(() => {
      const r = this.#first<{ link_id: string }>('SELECT link_id FROM links WHERE account = ?', a);
      if (r === undefined || r.link_id !== id) return false;
      this.#sql.exec('UPDATE links SET scopes = ?, updated_at = ? WHERE account = ?', JSON.stringify(sc), this.#now(), a);
      return true;
    });
  }
}
