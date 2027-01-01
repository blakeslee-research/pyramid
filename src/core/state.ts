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
/** Where mail_update's `remove` sends mail: the owner's choice on the owner page (schema v5, `control.mail_remove_to`). */
export type MailRemoveTarget = 'archive' | 'trash';
export interface LockoutStatus { locked: boolean; retryAfterSec: number; failures: number }
export interface StoredCredential { id: string; publicKey: Uint8Array; counter: number; transports: string[]; name: string; createdAt: number; lastUsedAt: number | null }
export interface EnrollmentState { hasCredentials: boolean; consumedSetupHash: string | null; webauthnUserId: string }
export type EnrollInput = { mode: 'setup'; setupHash: string; credential: StoredCredential }
  // `sessionHash`: the owner session that adds it, which must still exist when it is stored (checked in the same transaction).
  | { mode: 'add'; credential: StoredCredential; sessionHash?: string };
export type EnrollOutcome = { ok: true; replaced: number } | { ok: false; reason: 'setup_consumed' | 'duplicate' | 'too_many' | 'no_session' };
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
/** `<action>@g`, `<action>@t:<tag>`, `<action>@a:<account>` (UTC day only) and `imap-logins@a:<account>` (minute only). Since S3
 *  also `web-calls@g` and `web-calls@w:<id>` (UTC day only) and `web-minute@w:<id>` (minute only), written by the web tool runner (S4),
 *  and the mail-filter keys `mf-classify@g`, `mf-test@g`, `mf-classify@m:<account>`, `mf-withheld@m:<account>` and `mf-unchecked@m:<account>` (UTC day only),
 *  accepted with no writer until the mail-filter step. */
export type ScopedDailyQuotaKey = `${DailyQuotaKey}@g` | `${DailyQuotaKey}@t:${string}` | `${DailyQuotaKey}@a:${string}`
  | 'web-calls@g' | `web-calls@w:${string}`
  | 'mf-classify@g' | 'mf-test@g' | `mf-classify@m:${string}` | `mf-withheld@m:${string}` | `mf-unchecked@m:${string}`;
export type ScopedQuotaKey = ScopedDailyQuotaKey | `imap-logins@a:${string}` | `web-minute@w:${string}`;
/** `imap@<account>`, `smtp@<account>`: a separate lease pool per account. */
export type AccountLeaseKind = `${LeaseKind}@${string}`;
/** Capability probes (`caps:…`) and per-account connector caches (`c:<account>:<connector>:<key>`). */
export type ScopedCacheKey = `caps:${string}` | `c:${string}`;
/** One counter of a `consumeQuotas` batch: a per-UTC-day key; `limit` null = count only (never refused). */
export interface QuotaItem { key: DailyQuotaKey | ScopedDailyQuotaKey; amount: number; limit: number | null }
/** Allowed: each item's new total, in order. Refused: the first capped item that would exceed its limit (nothing written). */
export type QuotasResult = { allowed: true; used: number[] } | { allowed: false; index: number; used: number; limit: number };
export interface CardIndexEntry { href: string; etag: string; summaryJson: string }   // summaryJson: §9.8 "Index"
/** `account` (schema v4): present only for a row recorded for an account other than `icloud`; rows of `icloud` (the
 *  legacy alias) and rows written before v4 carry none, so their entries are exactly as before. */
export interface AuditEntry { at: number; cid: string; tool: string; outcome: 'ok' | ErrorCode; targets: string[]; decision: string | null;
  account?: string }
export type BackupKind = 'event' | 'contact';
/** `account`: as on AuditEntry. */
export interface BackupMeta { id: number; at: number; cid: string; kind: BackupKind; target: string; op: 'update' | 'delete'; bytes: number;
  account?: string }
/** The optional account of recordAudit and putBackup: absent, null or 'icloud' stores none (NULL); another account id is stored. */
export interface AccountArg { account?: string | null }
/** storageStats(): what the object holds against its storage bounds (LIMITS.auditMaxRows, LIMITS.backupMaxTotalBytes),
 *  and its schema: the stored version, the oldest code version that may open it (min_reader; the version when unset)
 *  and the object's own code version. The schema fields are optional: an object running older code omits them. */
export interface StorageStats { auditRows: number; auditMaxRows: number; backups: number; backupBytes: number; backupMaxBytes: number;
  schemaVersion?: number; minReader?: number; codeVersion?: number }
/** A linked work mail account (DESIGN §14). `sealed` is the AES-GCM-sealed refresh token (linked/seal.ts), never plaintext. */
export type LinkedProviderKey = 'm365' | 'gmail';
export interface LinkedAccountInfo { provider: LinkedProviderKey; address: string; linkId: string; linkedAt: number; updatedAt: number }
export interface LinkedAccountRecord extends LinkedAccountInfo { sealed: string }
// ----- schema v4 (GATEWAY-DESIGN §13.1; P3/D3): per-account rows. Shipped without callers (first callers from D4b). -----
/** Per-account health (GATEWAY-DESIGN §14): the breaker, and the last success and last error (a code, never upstream text).
 *  The last error code and time are KEPT after a later success (and the last success time after a later failure): a reader
 *  decides which is current by comparing lastOkAt with lastErrorAt. */
export interface AccountHealth { account: string; circuit: CircuitState; lastOkAt: number | null;
  /** 'upstream_auth_failed' (noteAuthFor 'failed') or, since S2's fix pass, 'app_credentials_rejected' (noteAuthFor
   *  'app_rejected'). Readers must treat any other stored string as a failure needing attention, never throw on it. */
  lastErrorCode: ErrorCode | 'app_credentials_rejected' | null;
  lastErrorAt: number | null }
/** The provider of a per-account OAuth link (the config schema's OAuth providers). */
export type LinkProvider = 'microsoft' | 'google';
/** A per-account OAuth link (`links` table). `scopes`: the granted scopes, sorted and de-duplicated. */
export interface LinkInfo { account: string; provider: LinkProvider; address: string; linkId: string; scopes: string[]; linkedAt: number;
  updatedAt: number }
/** `sealed`: the AES-GCM-sealed refresh token (the `s1.` form), never plaintext. */
export interface LinkRecord extends LinkInfo { sealed: string }
// ----- schema v6 (Run 2, deploy S1a): the settings document and the sealed panel secrets. Shipped without callers (first
// callers in S1b); permanent once deployed. -----
/** The head of the settings document: rev 0 with doc '' (and at 0) when nothing was ever written. `doc` is JSON text of an object. */
export interface SettingsHead { rev: number; at: number; doc: string }
/** settingsGet: the head, or only its rev when it equals the caller's `knownRev`. */
export type SettingsGetResult = SettingsHead | { rev: number; unchanged: true };
/** settingsApply: the new revision, or (compare-and-set lost) the current head rev and nothing written. */
export type SettingsApplyResult = { ok: true; rev: number; at: number } | { ok: false; rev: number };
/** One revision without its document: `bytes` is the document's UTF-8 length; `undoOf` the revision it undoes, if any. */
export interface SettingsHistoryEntry { rev: number; at: number; summary: string; undoOf: number | null; bytes: number }
/** One kept revision in full. */
export interface SettingsRevision { rev: number; at: number; doc: string; summary: string; undoOf: number | null }
/** A sealed secret's name and the time it was last put; never its value. */
export interface SealedSecretInfo { name: string; at: number }
/** accountPurge: the rows deleted per kind (`index`: card_index2 rows; `quotas`: quota rows of every window; `cache`: cache rows;
 *  `idempotency`: the account's idempotency rows; `secrets`: its sealed secrets, `acct:<account>` and `acct:<account>:…`). */
export interface AccountPurgeCounts { links: number; circuits: number; index: number; quotas: number; cache: number; idempotency: number;
  secrets: number }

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
  /** `keepSession`: every other owner session ends with the credential. */
  deleteCredential(id: string, keepSession?: string): Promise<boolean>;              // false when it is the last credential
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
  recordAudit(e: Omit<AuditEntry, 'at' | 'account'> & AccountArg): Promise<void>;   // kept 30 days; at most LIMITS.auditMaxRows rows (oldest dropped)
  listAudit(limit: number): Promise<AuditEntry[]>;              // newest first, limit ≤ 500
  auditQuery(filter: { tool: string | null; account: string | null; outcome: string | null }, beforeSeq: number | null, limit: number):
    Promise<{ rows: (AuditEntry & { seq: number })[]; scannedTo: number | null; scannedToAt: number | null }>;
     // (S3; the Activity page's paged read; first caller src/auth/owner.ts only, with a listAudit fallback. Never change it.)
     // Every argument violation is an invalid argument (a plain Error). filter: exactly the three keys, each null or a string:
     // `tool` /^[a-z][a-z0-9_]{0,40}$/ matches a row whose whole `tool` column equals it, or whose part before the first `/`
     // equals it, or whose part after the first `/` equals it (exact comparisons, never LIKE); `account` an account id (`icloud`
     // matches the rows with no account); `outcome` `ok`, `failed` (anything but ok) or one closed error code. beforeSeq: null or
     // an integer >= 1; limit: an integer 1..100. Retention is pruned first (as listAudit). One call examines at most 5,000 rows
     // with seq below beforeSeq, newest first, and returns at most `limit` matching rows, newest first, each with its `seq`
     // (the insertion number). scannedTo: the lowest seq examined (pass it as the next beforeSeq), or null once the oldest
     // stored row was examined (nothing older remains). scannedToAt: the `at` of the row scannedTo names (null when scannedTo
     // is null), so the caller can say how far back it searched even when that row is not a match
  putBackup(b: { cid: string; kind: BackupKind; target: string; op: 'update' | 'delete'; body: string } & AccountArg): Promise<number>; // kept 30 days;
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
  // ----- schema v4 (GATEWAY-DESIGN §13.1, P3): no caller before D4b (SEC-105). `account` is a config account id. -----
  // For `icloud` (the legacy alias, §13.5) the circuit methods read and write today's breaker in `control` and the
  // contact-index methods today's `card_index` rows, exactly as checkCircuit/noteAppleAuth/resetCircuit/cardIndexGet/
  // cardIndexApply do; the link methods refuse `icloud` (invalid argument).
  checkCircuitFor(account: string, fingerprint: string): Promise<CircuitState>;
     // as checkCircuit, per account: no row = closed (nothing written); open + fingerprint ≠ stored → closes
  noteAuthFor(account: string, outcome: 'ok' | 'failed' | 'app_rejected', fingerprint: string): Promise<CircuitState>;
     // as noteAppleAuth, per account (3 consecutive failures open it); also records health: 'ok' → lastOkAt, 'failed' →
     // lastErrorCode 'upstream_auth_failed' and lastErrorAt. 'app_rejected' (S2: the provider refused the panel APP's
     // client credentials) → lastErrorCode 'app_credentials_rejected' and lastErrorAt only: the breaker, its fingerprint
     // and lastOkAt are untouched, and the current circuit is returned. At most 256 circuit rows, one of them kept for
     // icloud's health: a new account beyond that is refused (throws)
  resetCircuitFor(account: string): Promise<void>;   // as resetCircuit; keeps the fingerprint and health
  healthFor(accounts: readonly string[]): Promise<AccountHealth[]>;   // 1-32 distinct accounts, in input order; reads only;
     // a sparse array (a hole), undefined or null item is an invalid argument
  linkGet(account: string): Promise<LinkRecord | null>;
  linkPut(account: string, provider: LinkProvider, address: string, sealed: string, scopes: string[]): Promise<LinkInfo>;
     // links (or re-links) `account`: replaces its earlier link and issues a fresh random linkId; 1-32 scopes; at most
     // 64 links (a new account beyond that is refused, throws)
  linkRotate(account: string, linkId: string, sealed: string): Promise<boolean>;
     // replaces the sealed token only while link `linkId` is still the current one (an unlink or re-link wins); false otherwise
  linkDelete(account: string, linkId?: string): Promise<boolean>;
     // unlinks; with `linkId`, only while that link is still the current one (a newer re-link is never deleted); false
     // when nothing was deleted
  linkList(): Promise<LinkInfo[]>;                                // without the sealed tokens, ordered by account
  cardIndex2Get(account: string, collection: string): Promise<CardIndexEntry[]>;
     // as cardIndexGet, per account: this account's entries for another collection are deleted on read
  cardIndex2Apply(account: string, collection: string, upserts: CardIndexEntry[], deleteHrefs: string[]): Promise<void>;
     // as cardIndexApply, per account (≤ 500 operations): clears only this account's entries for other collections.
     // Stricter than cardIndexApply for every account (icloud included): a hole, undefined or null entry in either array,
     // or an array where an upsert object is expected, is an invalid argument. At most 64 DISTINCT accounts (other than
     // icloud) may hold rows: the first apply of a further account is refused (throws) while 64 others hold rows; an
     // account that holds rows keeps working, and one whose rows were all deleted frees its place. Rows per account are
     // unbounded, as in today's index.
  // ----- owner preference (schema v5, deploy D4c-0b; first callers in D4c-0c). Never change these two. -----
  getMailRemoveDefault(): Promise<MailRemoveTarget>;   // 'trash' only when the stored value is exactly 'trash'; otherwise 'archive'
  setMailRemoveDefault(to: MailRemoveTarget): Promise<void>;   // exactly 'archive' or 'trash'; anything else is an invalid argument (nothing written)
  // ----- paging cursors (schema v4 `cursors`, deploy D6a; first callers in D6b). Never change these two. -----
  cursorPut(grant: string, tool: string, qhash: string, state: string): Promise<string>;
     // stores `state` (1..65,536 chars, else an invalid argument) bound to grant, tool and qhash (each 1..512 chars); returns a
     // random 22-char url-safe handle; the lifetime is fixed in the object at 1 hour; at most 5,000 rows: a put beyond that
     // evicts the oldest rows (never the new one)
  cursorTake(handle: string, grant: string, tool: string, qhash: string): Promise<string | null>;
     // the stored state, or null when the handle is absent, expired, or bound to another grant, tool or qhash (the cases are
     // not told apart); does not consume the row (it stays until it expires or is evicted)
  // ----- grant views (schema v4 `grant_views`, deploy D6b; first caller in D7a). Never change these two. -----
  grantViewPut(grant: string, configHash: string, view: string): Promise<void>;
     // upserts the view of (grant, configHash): grant 1..64 url-safe characters, configHash 64 lowercase hex, view JSON
     // text of at most 16,384 characters, else an invalid argument and nothing written; at most 8 rows per grant and 1,024
     // in total (the least recently used beyond either bound are evicted, never the row just written); rows neither put
     // nor read for 400 days are swept by the alarm (at most 1,000 per run)
  grantViewGet(grant: string, configHash: string | null): Promise<{ configHash: string; view: string; at: number } | null>;
     // the view of (grant, configHash), or with a null configHash the grant's most recently used one; null when none.
     // A hit refreshes the row's time (`at`, returned)
  // ----- schema v6 (Run 2, deploy S1a; first callers in S1b). Never change these ten. Every argument violation is an
  // invalid argument (a plain Error) and nothing is written. -----
  settingsGet(knownRev: number): Promise<SettingsGetResult>;
     // knownRev: an integer >= -1. The head (rev 0, at 0, doc '' when never written), or { rev, unchanged: true } when the
     // head rev equals knownRev (the document is not read out)
  settingsApply(expectRev: number, doc: string, summary: string, undoOf: number | null): Promise<SettingsApplyResult>;
     // compare-and-set on the head rev (expectRev an integer >= 0): a different head returns { ok: false, rev: head } and writes
     // nothing; otherwise stores revision head + 1 and returns it with its time. doc: well-formed JSON text of an object (not an
     // array or null), 1..1,048,576 UTF-8 bytes, never interpreted; summary: 1..1,024 characters, no control, format, separator
     // or lone-surrogate character; undoOf: null or a revision still kept (else an invalid argument). Keeps the newest 200
     // revisions (older ones are deleted in the same transaction)
  settingsHistory(limit: number, beforeRev: number | null): Promise<SettingsHistoryEntry[]>;
     // newest first, at most `limit` (1..200) revisions below beforeRev (an integer >= 0; null = from the head), no documents
  settingsRevision(rev: number): Promise<SettingsRevision | null>;   // a kept revision in full (rev an integer >= 0), or null
  secretPut(name: string, sealed: string): Promise<SealedSecretInfo>;
     // stores (or replaces) a sealed value. name /^(app|tool|acct):[a-z0-9][a-z0-9:_.-]{0,94}$/; sealed: `s1.` and one or more
     // dot-separated base64url segments, at most 16,384 characters. At most 256 rows: a NEW name beyond that is refused
     // (throws); replacing an existing name always fits
  secretGet(name: string): Promise<{ sealed: string; at: number } | null>;
  secretDelete(name: string): Promise<boolean>;                   // false when there was nothing to delete
  secretList(): Promise<SealedSecretInfo[]>;                       // names and times only, ordered by name; never a value
  accountPurge(account: string): Promise<AccountPurgeCounts>;
     // a config account id other than `icloud` (refused: invalid argument): deletes, in ONE transaction, its links and
     // circuits rows, its card_index2 rows, its quota rows (`<action>@a:<account>`, `imap-logins@a:<account>`) and its cache
     // rows (`c:<account>:…`), its sealed secrets (`acct:<account>`, `acct:<account>:…`) and its idempotency rows
     // (`<tool>:<account>:<key>`: an account id removed and created again must never replay the old account's stored result);
     // returns the counts. Audit and backup rows, leases and paging cursors are kept
  linkScopesSet(account: string, linkId: string, scopes: string[]): Promise<boolean>;
     // replaces the granted scopes (as linkPut: 1-32 scopes, sorted and de-duplicated; a hole, an inherited entry or a
     // non-plain array is an invalid argument) only while link `linkId` is still the account's current one; false otherwise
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
