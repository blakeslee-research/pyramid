// Durable Object RPC contract (DESIGN §6.6). Implemented by A in src/state/bridge-state.ts.
// Types plus getState() and stateCall(); no runtime `cloudflare:*` import.
import type { Env } from './env';
import { BridgeError, type ErrorCode } from './errors';

export type AppleService = 'imap' | 'smtp' | 'caldav' | 'carddav';
export interface CircuitState { open: boolean; consecutiveFailures: number; openedAt: number | null }
export interface ControlState { killSwitch: boolean; circuit: CircuitState; oauthClientId: string | null; hasCredentials: boolean;
  connectArmedUntil: number | null;
  /** Grants stamped before this value are invalid (revoke-all, enrollment/recovery, client rotation). 0 = never advanced.
   *  Optional only for source compatibility of hand-built objects; the Durable Object always reports it. */
  grantsNotBefore?: number }
export type OnceNamespace = 'authcode' | 'sent-append';
export type ChallengePurpose = 'register' | 'login' | 'consent' | 'add-passkey';
/** 'setup-global': the failed setup-token attempts of ALL addresses, keyed by the configured token (see auth/setup.ts). */
export type LockoutScope = 'passkey' | 'setup' | 'setup-global';
/** Single-use markers claimed only after the thing they guard verified: a WebAuthn challenge, an owner form token. */
export type UseKind = 'webauthn' | 'owner-action';
/** takeConnectArmForGrant: the arming is always cleared; when it was live, the grant stamp to record in the new grant. */
export type ConnectArmTake = { armed: true; grantedAt: number } | { armed: false };
export interface LockoutStatus { locked: boolean; retryAfterSec: number; failures: number }
export interface StoredCredential { id: string; publicKey: Uint8Array; counter: number; transports: string[]; name: string; createdAt: number; lastUsedAt: number | null }
export interface EnrollmentState { hasCredentials: boolean; consumedSetupHash: string | null; webauthnUserId: string }
export type EnrollInput = { mode: 'setup'; setupHash: string; credential: StoredCredential } | { mode: 'add'; credential: StoredCredential };
export type EnrollOutcome = { ok: true; replaced: number } | { ok: false; reason: 'setup_consumed' | 'duplicate' | 'too_many' };
export type LeaseKind = 'imap' | 'smtp';
export type LeaseResult = { granted: true } | { granted: false; retryAfterMs: number };
export type QuotaKey = 'send' | 'drafts' | 'mail-updates' | 'mail-trash' | 'calendar-writes' | 'contact-writes' | 'deletes' | 'imap-logins';
export interface QuotaResult { allowed: boolean; used: number; limit: number }
/** The per-UTC-day action quota keys: every QuotaKey but the per-minute `imap-logins` (which always has a limit). */
export type DailyQuotaKey = Exclude<QuotaKey, 'imap-logins'>;
export type IdemBeginResult = { state: 'new' } | { state: 'in_progress' } | { state: 'done'; resultJson: string } | { state: 'unknown' } | { state: 'mismatch' };
export type CacheKey = 'dav:caldav' | 'dav:carddav' | 'mail:folders';
// ----- widened key forms (GATEWAY-DESIGN §8.4, §13.5; C§2.4). Accepted from D2; nothing writes them before D4b. The
// Durable Object validates them with src/state/state-keys.ts; a suffixed `icloud` key or lease kind is refused. -----
/** `<action>@g`, `<action>@t:<tag>`, `<action>@a:<account>` (UTC day only) and `imap-logins@a:<account>` (minute only). */
export type ScopedDailyQuotaKey = `${DailyQuotaKey}@g` | `${DailyQuotaKey}@t:${string}` | `${DailyQuotaKey}@a:${string}`;
export type ScopedQuotaKey = ScopedDailyQuotaKey | `imap-logins@a:${string}`;
/** `imap@<account>`, `smtp@<account>`: a separate lease pool per account. */
export type AccountLeaseKind = `${LeaseKind}@${string}`;
/** Capability probes (`caps:…`) and per-account connector caches (`c:<account>:<connector>:<key>`). */
export type ScopedCacheKey = `caps:${string}` | `c:${string}`;
/** One counter of a `consumeQuotas` batch: a per-UTC-day key; `limit` null = count only (never refused). */
export interface QuotaItem { key: DailyQuotaKey | ScopedDailyQuotaKey; amount: number; limit: number | null }
/** Allowed: each item's new total, in order. Refused: the first capped item that would exceed its limit (nothing written). */
export type QuotasResult = { allowed: true; used: number[] } | { allowed: false; index: number; used: number; limit: number };
export interface CardIndexEntry { href: string; etag: string; summaryJson: string }   // summaryJson: §9.8 "Index"
export interface AuditEntry { at: number; cid: string; tool: string; outcome: 'ok' | ErrorCode; targets: string[]; decision: string | null }
export type BackupKind = 'event' | 'contact';
export interface BackupMeta { id: number; at: number; cid: string; kind: BackupKind; target: string; op: 'update' | 'delete'; bytes: number }
/** storageStats(): what the object holds against its storage bounds (LIMITS.auditMaxRows, LIMITS.backupMaxTotalBytes),
 *  and its schema: the stored version, the oldest code version that may open it (min_reader; the version when unset)
 *  and the object's own code version. The schema fields are optional: an object running older code omits them. */
export interface StorageStats { auditRows: number; auditMaxRows: number; backups: number; backupBytes: number; backupMaxBytes: number;
  schemaVersion?: number; minReader?: number; codeVersion?: number }
/** A linked work mail account (DESIGN §14). `sealed` is the AES-GCM-sealed refresh token (linked/seal.ts), never plaintext. */
export type LinkedProviderKey = 'm365' | 'gmail';
export interface LinkedAccountInfo { provider: LinkedProviderKey; address: string; linkId: string; linkedAt: number; updatedAt: number }
export interface LinkedAccountRecord extends LinkedAccountInfo { sealed: string }

export interface BridgeStateApi {
  getControl(): Promise<ControlState>;
  setKillSwitch(on: boolean): Promise<void>;
  setOAuthClientId(clientId: string | null): Promise<void>;
  armConnect(untilMs: number): Promise<void>;
  disarmConnect(): Promise<void>;
  checkCircuit(fingerprint: string): Promise<CircuitState>;    // open + fingerprint ≠ stored → closes
  noteAppleAuth(svc: AppleService, outcome: 'ok' | 'failed', fingerprint: string): Promise<CircuitState>; // 3 consecutive fails → open
  resetCircuit(): Promise<void>;
  claimOnce(ns: OnceNamespace, key: string, ttlSec: number): Promise<boolean>;  // true exactly once per (ns,key) until expiry/release
  releaseOnce(ns: OnceNamespace, key: string): Promise<void>;
  putChallenge(purpose: ChallengePurpose, challenge: string, bind: string, ttlSec: number, ipKey: string): Promise<void>;
     // ≤ 10 live challenges per ipKey (that ipKey's oldest is evicted) and ≤ 10,000 in total: at the total cap a new
     // challenge is refused (throws); a live challenge of another ipKey is never evicted
  takeChallenge(purpose: ChallengePurpose, challenge: string, bind: string): Promise<boolean>;  // single use
  lockoutStatus(scope: LockoutScope, ipKey: string): Promise<LockoutStatus>;
  recordFailure(scope: LockoutScope, ipKey: string): Promise<LockoutStatus>; // per (scope, ipKey): passkey 5/15 min → 15 min; setup 5/60 min → 60 min; setup-global 50/60 min → 60 min (a failed setup attempt is counted under both 'setup' and 'setup-global')
  clearFailures(scope: LockoutScope, ipKey: string): Promise<void>;
  getEnrollment(): Promise<EnrollmentState>;                   // creates webauthnUserId (32 random bytes, b64url) on first call
  listCredentials(): Promise<StoredCredential[]>;
  enrollCredential(input: EnrollInput): Promise<EnrollOutcome>; // 'setup': replace all + consume hash + delete sessions + disarm + advance the grants-not-valid-before epoch (every older grant stops working); 'add': one more credential, max 10 creds
  updateCredentialUse(id: string, counter: number): Promise<void>;
  deleteCredential(id: string): Promise<boolean>;              // false when it is the last credential
  createSession(tokenHash: string, csrfHash: string, ttlSec: number): Promise<void>;
  getSession(tokenHash: string): Promise<{ csrfHash: string; expiresAt: number } | null>;
  deleteSession(tokenHash: string): Promise<void>;
  acquireLease(kind: LeaseKind | AccountLeaseKind, holder: string, ttlMs: number, max: number): Promise<LeaseResult>;
  releaseLease(kind: LeaseKind | AccountLeaseKind, holder: string): Promise<void>;
  consumeQuota(key: QuotaKey | ScopedQuotaKey, amount: number, limit: number, window: 'utc-day' | 'minute'): Promise<QuotaResult>; // all-or-nothing; 0 = read
  countQuota(key: DailyQuotaKey | ScopedDailyQuotaKey, amount: number): Promise<{ used: number }>;
     // non-enforcing: adds `amount` to today's (UTC day) usage of `key` — the same counter consumeQuota reads — and
     // returns the new total (saturating at Number.MAX_SAFE_INTEGER); 0 = read. For a per-day action with no cap configured.
  consumeQuotas(items: readonly QuotaItem[]): Promise<QuotasResult>;
     // (D2; no caller before D4b; signature frozen) 1-32 distinct per-UTC-day keys in ONE transaction: every row is read
     // first; if any capped item would exceed its limit, the first such index is returned and NOTHING is written;
     // otherwise each item with amount > 0 is added (capped: used + amount; null limit: counted, saturating like
     // countQuota). Shares rows with consumeQuota/countQuota for the same key.
  idemBegin(key: string, tool: string, fingerprint: string): Promise<IdemBeginResult>;   // records kept 24 h
  idemFinish(key: string, outcome: 'done' | 'unknown' | 'failed', resultJson?: string): Promise<void>; // 'failed' deletes
  cacheGet(key: CacheKey | ScopedCacheKey): Promise<string | null>;
  cachePut(key: CacheKey | ScopedCacheKey, value: string, ttlSec: number): Promise<void>;
  cacheDelete(key: CacheKey | ScopedCacheKey): Promise<void>;
  cardIndexGet(collection: string): Promise<CardIndexEntry[]>;  // entries stored for another collection are deleted on read
  cardIndexApply(collection: string, upserts: CardIndexEntry[], deleteHrefs: string[]): Promise<void>;
  recordAudit(e: Omit<AuditEntry, 'at'>): Promise<void>;        // kept 30 days; at most LIMITS.auditMaxRows rows (oldest dropped)
  listAudit(limit: number): Promise<AuditEntry[]>;              // newest first, limit ≤ 500
  putBackup(b: { cid: string; kind: BackupKind; target: string; op: 'update' | 'delete'; body: string }): Promise<number>; // kept 30 days;
     // refused (throws, nothing stored) when the stored backups would exceed LIMITS.backupMaxTotalBytes (UTF-8 bytes)
  listBackups(limit: number): Promise<BackupMeta[]>;            // newest first, limit ≤ 500
  getBackup(id: number): Promise<{ meta: BackupMeta; body: string } | null>;
  // ----- auth-boundary review additions (2026-11-11) -----
  getChallengeKey(): Promise<string>;   // HMAC key for stateless WebAuthn challenges: 32 random bytes (b64url), made once, never rotated
  claimUse(kind: UseKind, key: string, ttlSec: number): Promise<boolean>;  // true exactly once per (kind,key) until expiry; no release
  takeConnectArmForGrant(): Promise<ConnectArmTake>;  // always clears the arming; when it was live, also issues a grant stamp
  advanceGrantsNotBefore(): Promise<number>;   // invalidates every grant stamped so far; returns the new grantsNotBefore
  // ----- storage-bounds review addition (2026-11-11) -----
  storageStats(): Promise<StorageStats>;   // audit row count, backup count and their total UTF-8 bytes, with the bounds
  // ----- linked work mail accounts (DESIGN §14) -----
  linkedGet(provider: LinkedProviderKey): Promise<LinkedAccountRecord | null>;
  linkedPut(provider: LinkedProviderKey, address: string, sealed: string): Promise<LinkedAccountInfo>;
     // links (or re-links): replaces any earlier link of `provider` and issues a fresh random linkId
  linkedRotate(provider: LinkedProviderKey, linkId: string, sealed: string): Promise<boolean>;
     // replaces the sealed token only while link `linkId` is still the current one (an unlink or re-link wins); false otherwise
  linkedDelete(provider: LinkedProviderKey): Promise<boolean>;   // unlinks; false when nothing was linked
  linkedList(): Promise<LinkedAccountInfo[]>;                     // without the sealed tokens, in provider order
}

export const STATE_OBJECT_NAME = 'bridge-state-v1';

/** The single BridgeState instance, as its RPC stub. */
export function getState(env: Env): BridgeStateApi {
  const ns = env.STATE;
  const stub = ns.get(ns.idFromName(STATE_OBJECT_NAME), { locationHint: 'enam' });
  // The RPC stub exposes every public method of BridgeState (which implements BridgeStateApi) as an async call.
  return stub as unknown as BridgeStateApi;
}

/**
 * Calls a Durable Object method (GATEWAY-DESIGN §13.4, SEC-105). During deploy skew the newest Worker can reach an object
 * still running the previous code; a method that object lacks becomes internal{state_method_missing}, never a fallback
 * to another path. A real RPC stub reports every name as a function and rejects the call with
 * `TypeError: The RPC receiver does not implement "<name>".`; a plain object simply lacks the property. Every other
 * error is rethrown unchanged.
 */
export async function stateCall<M extends keyof BridgeStateApi>(stub: BridgeStateApi, m: M,
  ...args: Parameters<BridgeStateApi[M]>): Promise<Awaited<ReturnType<BridgeStateApi[M]>>> {
  const missing = (cause?: unknown): BridgeError =>
    new BridgeError('internal', { reason: 'state_method_missing' }, cause === undefined ? undefined : { cause });
  const fn: unknown = (stub as unknown as Record<string, unknown>)[m];
  if (typeof fn !== 'function') throw missing();
  try {
    // Reflect.apply: on an RPC stub, `fn.apply` would itself be read as a remote property.
    return await (Reflect.apply(fn, stub, args) as Promise<Awaited<ReturnType<BridgeStateApi[M]>>>);
  } catch (e) {
    if (e instanceof TypeError && e.message.includes(`does not implement "${m}"`)) throw missing(e);
    throw e;
  }
}
