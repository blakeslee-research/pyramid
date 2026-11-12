// FROZEN COPY — NEVER EDIT. The Durable Object code of deploy step D2 (commit b73d3e8, src/state/bridge-state.ts), kept
// so the schema-v4 rollback rehearsal (test/unit/state/rollback-d3.test.ts) can open one store with the code a one-step
// rollback from D3 would run. Only these edits were made to the original: this header; the import paths (src/core from
// test/fixtures, and the frozen state-keys copy ./state-keys-d2); the class renamed BridgeStateD2; its `implements`
// clause removed (the API has grown since). `git diff --no-index` against `git show b73d3e8:src/state/bridge-state.ts`
// shows exactly these lines.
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
import { DurableObject } from 'cloudflare:workers';
import { b64urlEncode } from '../../src/core/crypto';
import type { Env } from '../../src/core/env';
import { ERROR_MESSAGES } from '../../src/core/errors';
import { LIMITS } from '../../src/core/limits';
import type {
  AppleService, AuditEntry, BackupKind, BackupMeta, BridgeStateApi, CacheKey, CardIndexEntry, ChallengePurpose, CircuitState,
  ConnectArmTake, ControlState, EnrollInput, EnrollOutcome, EnrollmentState, IdemBeginResult, LeaseKind, LeaseResult, LockoutScope,
  LockoutStatus, OnceNamespace, QuotaKey, QuotaResult, StorageStats, StoredCredential, UseKind,
  DailyQuotaKey, LinkedAccountInfo, LinkedAccountRecord, LinkedProviderKey,
  AccountLeaseKind, QuotaItem, QuotasResult, ScopedCacheKey, ScopedDailyQuotaKey, ScopedQuotaKey,
} from '../../src/core/state';
import { isCacheKey, isDailyQuotaKey, isLeaseKind, isQuotaKey, MAX_QUOTA_ITEMS } from './state-keys-d2';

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
/** A sealed refresh token ('s1.' + iv + '.' + ciphertext, base64url): bounded well above any real token. */
const SEALED_RE = /^s1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{24,16384}$/;
const LINK_ID_RE = /^[A-Za-z0-9_-]{22}$/;
const MAX_ADDRESS = 254;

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

/** One migration step: an SQL statement, or a column added only when `pragma_table_info(table)` lacks it. */
export type MigrationStep = string | { addColumn: [table: string, column: string, decl: string] };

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

function runStep(sql: SqlStorage, step: MigrationStep): void {
  if (typeof step === 'string') {
    sql.exec(step);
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
}
interface CredentialRow extends Row {
  id: string; public_key: ArrayBuffer; counter: number; transports: string; name: string; created_at: number; last_used_at: number | null;
}
interface BackupRow extends Row { id: number; at: number; cid: string; kind: string; target: string; op: string; bytes: number }
interface LinkedRow extends Row { provider: string; address: string; sealed: string; link_id: string; linked_at: number; updated_at: number }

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
  return { id: r.id, at: r.at, cid: r.cid, kind: r.kind as BackupKind, target: r.target, op: r.op as 'update' | 'delete', bytes: r.bytes };
}

// ---------------------------------------------------------------------------------------------

export class BridgeStateD2 extends DurableObject<Env> {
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

  async deleteCredential(id: string): Promise<boolean> {
    S512(id, 'id');
    return this.#tx(() => {
      if (this.#first('SELECT 1 AS x FROM credentials WHERE id = ?', id) === undefined) return false;
      if (this.#credentialCount() <= 1) return false;
      this.#sql.exec('DELETE FROM credentials WHERE id = ?', id);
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

  async recordAudit(e: Omit<AuditEntry, 'at'>): Promise<void> {
    const x = obj(e, 'audit');
    const cid = S512(x.cid, 'cid');
    const tool = S512(x.tool, 'tool');
    const outcome = x.outcome;
    if (typeof outcome !== 'string' || (outcome !== 'ok' && !Object.hasOwn(ERROR_MESSAGES, outcome))) throw invalidArg('outcome');
    if (!Array.isArray(x.targets) || x.targets.length > MAX_TARGETS) throw invalidArg('targets');
    const targets = x.targets.map((t) => S2048(t, 'targets[]'));
    const decision = x.decision === null ? null : str(x.decision, 'decision', MAX_DECISION);
    this.#tx(() => {
      const t = this.#now();
      this.#pruneRetention(t);
      this.#sql.exec('INSERT INTO audit (at, cid, tool, outcome, targets, decision) VALUES (?, ?, ?, ?, ?, ?)',
        t, cid, tool, outcome, JSON.stringify(targets), decision);
      // Storage bound: at most AUDIT_MAX_ROWS rows; the oldest beyond it are dropped (seq is the insertion order).
      this.#sql.exec('DELETE FROM audit WHERE seq <= (SELECT seq FROM audit ORDER BY seq DESC LIMIT 1 OFFSET ?)', AUDIT_MAX_ROWS);
    });
  }

  async listAudit(limit: number): Promise<AuditEntry[]> {
    if (num(limit, 'limit') > MAX_LIST_LIMIT) throw invalidArg('limit');
    return this.#tx(() => {
      this.#pruneRetention(this.#now());
      return this.#rows<{ at: number; cid: string; tool: string; outcome: string; targets: string; decision: string | null }>(
        'SELECT at, cid, tool, outcome, targets, decision FROM audit ORDER BY seq DESC LIMIT ?', limit)
        .map((r): AuditEntry => ({
          at: r.at, cid: r.cid, tool: r.tool, outcome: r.outcome as AuditEntry['outcome'],
          targets: JSON.parse(r.targets) as string[], decision: r.decision,
        }));
    });
  }

  // ----- backups (previous ICS/VCF, kept 30 days) -----

  async putBackup(b: { cid: string; kind: BackupKind; target: string; op: 'update' | 'delete'; body: string }): Promise<number> {
    const x = obj(b, 'backup');
    const cid = S512(x.cid, 'cid');
    const kind = oneOf(x.kind, BACKUP_KINDS, 'kind');
    const target = S2048(x.target, 'target');
    const op = oneOf(x.op, BACKUP_OPS, 'op');
    const body = str(x.body, 'body', MAX_BACKUP_BODY, true);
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
      this.#sql.exec('INSERT INTO backups (id, at, cid, kind, target, op, bytes) VALUES (?, ?, ?, ?, ?, ?, ?)',
        id, t, cid, kind, target, op, bytes);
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
      return this.#rows<BackupRow>('SELECT id, at, cid, kind, target, op, bytes FROM backups ORDER BY id DESC LIMIT ?', limit)
        .map(backupMetaOf);
    });
  }

  async getBackup(id: number): Promise<{ meta: BackupMeta; body: string } | null> {
    num(id, 'id');
    return this.#tx(() => {
      this.#pruneRetention(this.#now());
      const r = this.#first<BackupRow>('SELECT id, at, cid, kind, target, op, bytes FROM backups WHERE id = ?', id);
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
}
