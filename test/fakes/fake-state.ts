// FakeState (DESIGN §10.1): a complete in-memory BridgeStateApi with the §6.6 semantics and argument limits.
// Faithful to the real Durable Object in the ways that matter to callers:
//  - every method does all of its work synchronously before its first await point, so each call is atomic;
//  - argument violations throw a plain Error (a BridgeError thrown inside a DO arrives over RPC as a plain Error);
//  - results are structured-cloned, so callers cannot alias internal state (as with RPC).
// Time comes from `now()` (default Date.now); pass a FakeClock to control expiry.
import { b64urlEncode } from '../../src/core/crypto';
import type { ErrorCode } from '../../src/core/errors';
import { LIMITS } from '../../src/core/limits';
import type {
  AppleService, AuditEntry, BackupKind, BackupMeta, BridgeStateApi, CacheKey, CardIndexEntry, ChallengePurpose, CircuitState,
  ConnectArmTake, ControlState, EnrollInput, EnrollOutcome, EnrollmentState, IdemBeginResult, LeaseKind, LeaseResult, LockoutScope,
  LockoutStatus, OnceNamespace, QuotaKey, QuotaResult, StorageStats, StoredCredential, UseKind,
  DailyQuotaKey, LinkedAccountInfo, LinkedAccountRecord, LinkedProviderKey,
  AccountLeaseKind, QuotaItem, QuotasResult, ScopedCacheKey, ScopedDailyQuotaKey, ScopedQuotaKey,
  AccountArg, AccountHealth, LinkInfo, LinkProvider, LinkRecord, MailRemoveTarget,
  AccountPurgeCounts, SealedSecretInfo, SettingsApplyResult, SettingsGetResult, SettingsHistoryEntry, SettingsRevision,
} from '../../src/core/state';
import {
  isAccountId, isCacheKey, isDailyQuotaKey, isLeaseKind, isQuotaKey, LEGACY_STORAGE_ACCOUNT, LINK_PROVIDERS, MAX_QUOTA_ITEMS,
  accountCachePrefix, accountQuotaKeys,
} from '../../src/state/state-keys';

/** A manually advanced clock. */
export class FakeClock {
  constructor(private t: number = Date.UTC(2026, 10, 11, 12, 0, 0)) {}
  readonly now = (): number => this.t;
  advance(ms: number): void { this.t += ms; }
  set(ms: number): void { this.t = ms; }
}

const ERROR_CODES: ReadonlySet<string> = new Set<ErrorCode>([
  'invalid_input', 'not_found', 'stale_id', 'conflict', 'gate_refused', 'readonly_calendar', 'daily_cap_reached', 'busy',
  'rate_limited', 'too_large', 'unsupported', 'upstream_unavailable', 'upstream_auth_failed', 'circuit_open', 'disabled',
  'outcome_unknown', 'in_progress', 'internal',
]);
const APPLE_SERVICES = ['imap', 'smtp', 'caldav', 'carddav'] as const;
const ONCE_NS = ['authcode', 'sent-append'] as const;
const PURPOSES = ['register', 'login', 'consent', 'add-passkey'] as const;
const LOCKOUT_SCOPES = ['passkey', 'setup', 'setup-global'] as const;
const USE_KINDS = ['webauthn', 'owner-action'] as const;
/** The claims-map key separator (NUL, as in the other `${ns}…${key}` keys of this file), built at runtime. */
const SEP = String.fromCharCode(0);
// Quota keys, lease kinds and cache keys: the same validators as the real object (src/state/state-keys.ts).
type AnyLeaseKind = LeaseKind | AccountLeaseKind;
type AnyCacheKey = CacheKey | ScopedCacheKey;
const BACKUP_KINDS = ['event', 'contact'] as const;
const LINKED_PROVIDER_KEYS = ['m365', 'gmail'] as const;
const SEALED_RE = /^s1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{24,16384}$/;
const LINK_ID_RE = /^[A-Za-z0-9_-]{22}$/;
// Schema v4 (mirror of BridgeState): argument limits and storage bounds of the per-account rows.
const LINK_SCOPE_RE = /^[\x21-\x7e]{1,256}$/;
const MAX_LINK_SCOPES = 32;
const MAX_HEALTH_ACCOUNTS = 32;
const MAX_CIRCUIT_ROWS = 256;   // one kept for icloud's health row
const MAX_LINK_ROWS = 64;
const MAX_INDEX_ACCOUNTS = 64;   // distinct accounts (other than icloud) holding card_index2 rows; rows per account are unbounded
// Schema v4 `cursors` (mirror of BridgeState): fixed lifetime, state limit and row bound.
const CURSOR_TTL_MS = 3600_000;
const MAX_CURSOR_STATE = 65_536;
const MAX_CURSOR_ROWS = 5_000;
// Schema v6 `settings_revs` and `sealed_secrets` (mirror of BridgeState): argument limits and storage bounds.
const MAX_SETTINGS_REVS = 200;
const MAX_SETTINGS_DOC_BYTES = 1_048_576;
const MAX_SETTINGS_SUMMARY = 1_024;
const SUMMARY_UNPRINTABLE_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;
const SECRET_NAME_RE = /^(app|tool|acct):[a-z0-9][a-z0-9:_.-]{0,94}$/;
const SEALED_SECRET_RE = /^s1\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/;
const MAX_SEALED_SECRET = 16_384;
const MAX_SEALED_SECRET_ROWS = 256;

const LOCKOUT = {
  passkey: { max: 5, windowMs: 15 * 60_000, lockMs: 15 * 60_000 },
  setup: { max: 5, windowMs: 60 * 60_000, lockMs: 60 * 60_000 },
  'setup-global': { max: 50, windowMs: 60 * 60_000, lockMs: 60 * 60_000 },
} as const;
const CHALLENGES_PER_IP = 10;
const CHALLENGES_TOTAL = 10_000;
const MAX_CREDENTIALS = 10;
const CIRCUIT_THRESHOLD = 3;
const IDEM_TTL_MS = 24 * 3600_000;
const RETENTION_MS = 30 * 86_400_000;

// ---------------------------------------------------------------------------------------------
// Argument validation (§6.6): a violation throws a plain Error.

const invalidArg = (what: string): Error => new Error(`fake-state: invalid argument ${what}`);

function str(v: unknown, what: string, max: number, allowEmpty = false): string {
  if (typeof v !== 'string' || v.length > max || (!allowEmpty && v.length === 0)) throw invalidArg(what);
  return v;
}
function num(v: unknown, what: string, integer = true): number {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || (integer && !Number.isInteger(v))) throw invalidArg(what);
  return v;
}
function oneOf<T extends string>(v: unknown, allowed: readonly T[], what: string): T {
  if (typeof v !== 'string' || !(allowed as readonly string[]).includes(v)) throw invalidArg(what);
  return v as T;
}
function bool(v: unknown, what: string): boolean {
  if (typeof v !== 'boolean') throw invalidArg(what);
  return v;
}
function keyArg<T extends string>(v: unknown, ok: (x: unknown) => boolean, what: string): T {
  if (typeof v !== 'string' || !ok(v)) throw invalidArg(what);
  return v as T;
}
/** Mirror of BridgeState's consumeQuotas argument check. */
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
const S512 = (v: unknown, what: string): string => str(v, what, 512);
const S2048 = (v: unknown, what: string): string => str(v, what, 2048);
/** An absolute expiry; throws like the real object if the arithmetic leaves the finite range. */
function expiry(t: number, ms: number, what: string): number {
  const e = t + ms;
  if (!Number.isFinite(e)) throw invalidArg(what);
  return e;
}

function validateCredential(c: unknown): StoredCredential {
  if (c === null || typeof c !== 'object') throw invalidArg('credential');
  const x = c as Record<string, unknown>;
  S512(x.id, 'credential.id');
  if (!(x.publicKey instanceof Uint8Array) || x.publicKey.byteLength === 0 || x.publicKey.byteLength > 1024) throw invalidArg('credential.publicKey');
  num(x.counter, 'credential.counter');
  if (!Array.isArray(x.transports) || x.transports.length > 10) throw invalidArg('credential.transports');
  for (const t of x.transports) str(t, 'credential.transports[]', 32);
  str(x.name, 'credential.name', 64, true);
  num(x.createdAt, 'credential.createdAt');
  if (x.lastUsedAt !== null) num(x.lastUsedAt, 'credential.lastUsedAt');
  return c as StoredCredential;
}

const clone = <T>(v: T): T => structuredClone(v);

// Schema v4 arguments (mirror of BridgeState's).
function accountArg(v: unknown, what = 'account'): string {
  return keyArg<string>(v, isAccountId, what);
}
function linkAccountArg(v: unknown): string {
  const a = accountArg(v);
  if (a === LEGACY_STORAGE_ACCOUNT) throw invalidArg('account');
  return a;
}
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
function scopesArg(v: unknown): string[] {
  if (!Array.isArray(v) || v.length < 1 || v.length > MAX_LINK_SCOPES) throw invalidArg('scopes');
  for (const s of v) if (typeof s !== 'string' || !LINK_SCOPE_RE.test(s)) throw invalidArg('scopes[]');
  return [...new Set(v as string[])].sort();
}
function accountsArg(v: unknown): string[] {
  if (!Array.isArray(v) || v.length < 1 || v.length > MAX_HEALTH_ACCOUNTS) throw invalidArg('accounts');
  const list = Array.from(v as unknown[], (a) => accountArg(a, 'accounts[]'));   // visits every index: a hole is refused
  if (new Set(list).size !== list.length) throw invalidArg('accounts');
  return list;
}
/** cardIndex2Apply's operation checks (cardIndexApply keeps its own, looser ones): no hole, undefined, null or array entry. */
function cardIndexOpsArg(upserts: unknown, deleteHrefs: unknown): { ups: CardIndexEntry[]; dels: string[] } {
  if (!Array.isArray(upserts) || !Array.isArray(deleteHrefs) || upserts.length + deleteHrefs.length > 500) throw invalidArg('upserts/deleteHrefs');
  const ups = Array.from(upserts as unknown[], (u: unknown): CardIndexEntry => {
    if (u === null || typeof u !== 'object' || Array.isArray(u)) throw invalidArg('upsert');
    const x = u as Record<string, unknown>;
    return { href: S2048(x.href, 'upsert.href'), etag: S512(x.etag, 'upsert.etag'), summaryJson: str(x.summaryJson, 'upsert.summaryJson', 65_536) };
  });
  return { ups, dels: Array.from(deleteHrefs as unknown[], (h: unknown) => S2048(h, 'deleteHref')) };
}
// Schema v6 arguments (mirror of BridgeState's).
function intArg(v: unknown, what: string, min: number): number {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < min) throw invalidArg(what);
  return v;
}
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
/** noteAppleAuth's breaker rule, for any account. */
function breakerAfter(cur: CircuitState, storedFp: string | null, o: 'ok' | 'failed', fp: string, t: number): CircuitState {
  if (o === 'ok') return { open: false, consecutiveFailures: 0, openedAt: null };
  const failures = fp === storedFp ? cur.consecutiveFailures + 1 : 1;
  const open = cur.open || failures >= CIRCUIT_THRESHOLD;
  return { open, consecutiveFailures: failures, openedAt: open ? (cur.openedAt ?? t) : null };
}

// ---------------------------------------------------------------------------------------------

interface Challenge { purpose: ChallengePurpose; challenge: string; bind: string; ipKey: string; expiresAt: number; seq: number }
interface IdemRecord { tool: string; fingerprint: string; state: 'in_progress' | 'done' | 'unknown'; resultJson: string | null; expiresAt: number }
interface StoredBackup { meta: BackupMeta; body: string }

export interface FakeStateOptions {
  now?: () => number;
}

export class FakeState implements BridgeStateApi {
  readonly now: () => number;

  // Inspectable internals (read them in tests; mutate only through the API or the helpers below).
  killSwitch = false;
  oauthClientId: string | null = null;
  connectArmedUntil: number | null = null;
  /** Schema v5 `control.mail_remove_to` (default 'archive'). A test may store any other string here to mimic a raw stored value. */
  mailRemoveTo: string = 'archive';
  circuit: CircuitState = { open: false, consecutiveFailures: 0, openedAt: null };
  circuitFingerprint: string | null = null;
  readonly claims = new Map<string, number>();                 // `${ns}\u0000${key}` → expiresAt
  readonly challenges: Challenge[] = [];
  readonly lockouts = new Map<string, { failures: number[]; lockedUntil: number | null }>();
  credentials: StoredCredential[] = [];
  consumedSetupHash: string | null = null;
  webauthnUserId: string | null = null;
  readonly sessions = new Map<string, { csrfHash: string; expiresAt: number }>();
  readonly leases = new Map<AnyLeaseKind, Map<string, number>>();  // kind → holder → expiresAt
  readonly quotas = new Map<string, number>();                  // `${key}\u0000${windowId}` → used
  readonly idem = new Map<string, IdemRecord>();
  readonly cache = new Map<AnyCacheKey, { value: string; expiresAt: number }>();
  cardIndexCollection: string | null = null;
  readonly cardIndex = new Map<string, CardIndexEntry>();
  readonly audit: AuditEntry[] = [];
  readonly backups: StoredBackup[] = [];
  /** Stateless-challenge HMAC key (b64url), created on first getChallengeKey(). */
  challengeKey: string | null = null;
  /** Grant epoch and the logical clock issuing grant stamps (see BridgeState). */
  grantsNotBefore = 0;
  grantClock = 0;
  /** Linked work mail accounts by provider (sealed refresh tokens). */
  readonly linked = new Map<LinkedProviderKey, LinkedAccountRecord>();
  /** Schema v4 `circuits` rows by account (for icloud only the health fields are used: its breaker is `circuit` above). */
  readonly circuits = new Map<string, { circuit: CircuitState; fp: string | null; lastOkAt: number | null;
    lastErrorCode: AccountHealth['lastErrorCode']; lastErrorAt: number | null }>();
  /** Schema v4 `links` rows by account. */
  readonly links = new Map<string, LinkRecord>();
  /** Schema v4 `card_index2`: per account (never icloud, whose index is `cardIndex` above), one collection at a time. */
  readonly cardIndex2 = new Map<string, { collection: string; entries: Map<string, CardIndexEntry> }>();
  /** Schema v4 `cursors` rows by handle, oldest first (insertion order; the real object evicts by expiry, then insertion order). */
  readonly cursors = new Map<string, { grant: string; tool: string; qhash: string; state: string; expiresAt: number }>();
  private nextBackupId = 1;
  private challengeSeq = 0;

  /** Every call, in order: method name and (cloned) arguments. */
  readonly calls: { method: keyof BridgeStateApi; args: unknown[] }[] = [];
  private readonly failures = new Map<keyof BridgeStateApi, { remaining: number; error: () => Error }>();

  constructor(opts: FakeStateOptions = {}) {
    this.now = opts.now ?? (() => Date.now());
  }

  /** Makes the next `times` calls of `method` throw (a plain Error by default), e.g. to test fail-closed paths. */
  failNext(method: keyof BridgeStateApi, times = 1, error: () => Error = () => new Error(`fake-state: injected ${String(method)} failure`)): void {
    this.failures.set(method, { remaining: times, error });
  }

  /** Number of recorded calls to `method`. */
  callCount(method: keyof BridgeStateApi): number {
    return this.calls.filter((c) => c.method === method).length;
  }

  /** Current usage of a quota in the window that contains now. */
  quotaUsed(key: QuotaKey | ScopedQuotaKey, window: 'utc-day' | 'minute'): number {
    return this.quotas.get(`${key}\u0000${this.windowId(window)}`) ?? 0;
  }

  /** Records the call and applies an injected failure; synchronous. */
  private enter(method: keyof BridgeStateApi, args: unknown[]): void {
    let copy: unknown[];
    try { copy = clone(args); } catch { copy = args; }
    this.calls.push({ method, args: copy });
    const f = this.failures.get(method);
    if (f !== undefined && f.remaining > 0) {
      f.remaining--;
      if (f.remaining === 0) this.failures.delete(method);
      throw f.error();
    }
  }

  private windowId(window: 'utc-day' | 'minute'): number {
    return Math.floor(this.now() / (window === 'utc-day' ? 86_400_000 : 60_000));
  }

  // ----- control -----

  async getControl(): Promise<ControlState> {
    this.enter('getControl', []);
    const t = this.now();
    return clone({
      killSwitch: this.killSwitch,
      circuit: this.circuit,
      oauthClientId: this.oauthClientId,
      hasCredentials: this.credentials.length > 0,
      connectArmedUntil: this.connectArmedUntil !== null && this.connectArmedUntil > t ? this.connectArmedUntil : null,
      grantsNotBefore: this.grantsNotBefore,
    });
  }

  async setKillSwitch(on: boolean): Promise<void> {
    this.enter('setKillSwitch', [on]);
    this.killSwitch = bool(on, 'on');
  }

  async setOAuthClientId(clientId: string | null): Promise<void> {
    this.enter('setOAuthClientId', [clientId]);
    this.oauthClientId = clientId === null ? null : S512(clientId, 'clientId');
  }

  async armConnect(untilMs: number): Promise<void> {
    this.enter('armConnect', [untilMs]);
    // Defence in depth, as in the real object: arming never lasts longer than LIMITS.connectArmMs from now.
    this.connectArmedUntil = Math.min(num(untilMs, 'untilMs'), this.now() + LIMITS.connectArmMs);
  }

  async disarmConnect(): Promise<void> {
    this.enter('disarmConnect', []);
    this.connectArmedUntil = null;
  }

  // Schema v5 (mirror BridgeState exactly): any stored value other than exactly 'trash' reads as 'archive'.
  async getMailRemoveDefault(): Promise<MailRemoveTarget> {
    this.enter('getMailRemoveDefault', []);
    return this.mailRemoveTo === 'trash' ? 'trash' : 'archive';
  }

  async setMailRemoveDefault(to: MailRemoveTarget): Promise<void> {
    this.enter('setMailRemoveDefault', [to]);
    this.mailRemoveTo = oneOf(to, ['archive', 'trash'] as const, 'to');
  }

  // ----- circuit breaker -----

  async checkCircuit(fingerprint: string): Promise<CircuitState> {
    this.enter('checkCircuit', [fingerprint]);
    S512(fingerprint, 'fingerprint');
    if (this.circuit.open && fingerprint !== this.circuitFingerprint) {
      this.circuit = { open: false, consecutiveFailures: 0, openedAt: null };
      this.circuitFingerprint = fingerprint;
    }
    return clone(this.circuit);
  }

  async noteAppleAuth(svc: AppleService, outcome: 'ok' | 'failed', fingerprint: string): Promise<CircuitState> {
    this.enter('noteAppleAuth', [svc, outcome, fingerprint]);
    oneOf(svc, APPLE_SERVICES, 'svc');
    oneOf(outcome, ['ok', 'failed'] as const, 'outcome');
    S512(fingerprint, 'fingerprint');
    if (outcome === 'ok') {
      this.circuit = { open: false, consecutiveFailures: 0, openedAt: null };
      this.circuitFingerprint = fingerprint;
    } else {
      // Failures count consecutively for one credential; a new fingerprint starts the count afresh.
      const failures = fingerprint === this.circuitFingerprint ? this.circuit.consecutiveFailures + 1 : 1;
      this.circuitFingerprint = fingerprint;
      const open = this.circuit.open || failures >= CIRCUIT_THRESHOLD;
      this.circuit = { open, consecutiveFailures: failures, openedAt: open ? (this.circuit.openedAt ?? this.now()) : null };
    }
    return clone(this.circuit);
  }

  async resetCircuit(): Promise<void> {
    this.enter('resetCircuit', []);
    this.circuit = { open: false, consecutiveFailures: 0, openedAt: null };
  }

  // ----- single-use claims -----

  async claimOnce(ns: OnceNamespace, key: string, ttlSec: number): Promise<boolean> {
    this.enter('claimOnce', [ns, key, ttlSec]);
    oneOf(ns, ONCE_NS, 'ns');
    S512(key, 'key');
    if (num(ttlSec, 'ttlSec') === 0) throw invalidArg('ttlSec');
    const k = `${ns}\u0000${key}`;
    const exp = this.claims.get(k);
    if (exp !== undefined && exp > this.now()) return false;
    this.claims.set(k, expiry(this.now(), ttlSec * 1000, 'ttlSec'));
    return true;
  }

  async releaseOnce(ns: OnceNamespace, key: string): Promise<void> {
    this.enter('releaseOnce', [ns, key]);
    oneOf(ns, ONCE_NS, 'ns');
    this.claims.delete(`${ns}\u0000${S512(key, 'key')}`);
  }

  // ----- WebAuthn challenges -----

  async putChallenge(purpose: ChallengePurpose, challenge: string, bind: string, ttlSec: number, ipKey: string): Promise<void> {
    this.enter('putChallenge', [purpose, challenge, bind, ttlSec, ipKey]);
    oneOf(purpose, PURPOSES, 'purpose');
    S512(challenge, 'challenge');
    S512(bind, 'bind');
    S512(ipKey, 'ipKey');
    if (num(ttlSec, 'ttlSec') === 0) throw invalidArg('ttlSec');
    const exp = expiry(this.now(), ttlSec * 1000, 'ttlSec');
    // Computed first and applied only on success, like the real object's transaction (a refusal changes nothing).
    const t = this.now();
    // Expired entries go; the same challenge value replaces the old entry.
    const live = this.challenges.filter((c) => c.expiresAt > t && c.challenge !== challenge);
    // ≤ 10 per ipKey: this ipKey's own oldest make room.
    const mine = live.filter((c) => c.ipKey === ipKey).sort((a, b) => a.seq - b.seq);
    const drop = new Set(mine.slice(0, Math.max(0, mine.length - (CHALLENGES_PER_IP - 1))));
    const kept = live.filter((c) => !drop.has(c));
    // ≤ 10,000 in total, never by evicting another ipKey's live challenge: at the cap the new one is refused.
    if (kept.length >= CHALLENGES_TOTAL) throw new Error('fake-state: challenge store full');
    this.challenges.splice(0, this.challenges.length, ...kept, { purpose, challenge, bind, ipKey, expiresAt: exp, seq: this.challengeSeq++ });
  }

  async takeChallenge(purpose: ChallengePurpose, challenge: string, bind: string): Promise<boolean> {
    this.enter('takeChallenge', [purpose, challenge, bind]);
    oneOf(purpose, PURPOSES, 'purpose');
    S512(challenge, 'challenge');
    S512(bind, 'bind');
    const i = this.challenges.findIndex((c) => c.challenge === challenge);
    if (i < 0) return false;
    const c = this.challenges[i]!;
    // Single use: any take of an existing challenge consumes it, matching or not.
    this.challenges.splice(i, 1);
    return c.purpose === purpose && c.bind === bind && c.expiresAt > this.now();
  }

  // ----- per-IP lockouts -----

  private lockoutEntry(scope: LockoutScope, ipKey: string): { failures: number[]; lockedUntil: number | null } {
    const k = `${scope}\u0000${ipKey}`;
    let e = this.lockouts.get(k);
    if (e === undefined) {
      e = { failures: [], lockedUntil: null };
      this.lockouts.set(k, e);
    }
    const t = this.now();
    if (e.lockedUntil !== null && e.lockedUntil <= t) {
      e.lockedUntil = null;
      e.failures = [];
    }
    const windowMs = LOCKOUT[scope].windowMs;
    e.failures = e.failures.filter((f) => f > t - windowMs);
    return e;
  }

  private lockoutView(e: { failures: number[]; lockedUntil: number | null }): LockoutStatus {
    const t = this.now();
    const locked = e.lockedUntil !== null && e.lockedUntil > t;
    return { locked, retryAfterSec: locked ? Math.ceil((e.lockedUntil! - t) / 1000) : 0, failures: e.failures.length };
  }

  async lockoutStatus(scope: LockoutScope, ipKey: string): Promise<LockoutStatus> {
    this.enter('lockoutStatus', [scope, ipKey]);
    oneOf(scope, LOCKOUT_SCOPES, 'scope');
    return this.lockoutView(this.lockoutEntry(scope, S512(ipKey, 'ipKey')));
  }

  async recordFailure(scope: LockoutScope, ipKey: string): Promise<LockoutStatus> {
    this.enter('recordFailure', [scope, ipKey]);
    oneOf(scope, LOCKOUT_SCOPES, 'scope');
    const e = this.lockoutEntry(scope, S512(ipKey, 'ipKey'));
    const t = this.now();
    e.failures.push(t);
    if (e.lockedUntil === null && e.failures.length >= LOCKOUT[scope].max) e.lockedUntil = t + LOCKOUT[scope].lockMs;
    return this.lockoutView(e);
  }

  async clearFailures(scope: LockoutScope, ipKey: string): Promise<void> {
    this.enter('clearFailures', [scope, ipKey]);
    oneOf(scope, LOCKOUT_SCOPES, 'scope');
    this.lockouts.delete(`${scope}\u0000${S512(ipKey, 'ipKey')}`);
  }

  // ----- enrollment and credentials -----

  async getEnrollment(): Promise<EnrollmentState> {
    this.enter('getEnrollment', []);
    if (this.webauthnUserId === null) {
      const b = new Uint8Array(32);
      crypto.getRandomValues(b);
      this.webauthnUserId = b64urlEncode(b);
    }
    return { hasCredentials: this.credentials.length > 0, consumedSetupHash: this.consumedSetupHash, webauthnUserId: this.webauthnUserId };
  }

  async listCredentials(): Promise<StoredCredential[]> {
    this.enter('listCredentials', []);
    return clone(this.credentials);
  }

  async enrollCredential(input: EnrollInput): Promise<EnrollOutcome> {
    this.enter('enrollCredential', [input]);
    if (input === null || typeof input !== 'object') throw invalidArg('input');
    const mode = oneOf(input.mode, ['setup', 'add'] as const, 'mode');
    const credential = clone(validateCredential(input.credential));
    if (mode === 'setup') {
      const setupHash = S512((input as { setupHash: unknown }).setupHash, 'setupHash');
      if (this.consumedSetupHash === setupHash) return { ok: false, reason: 'setup_consumed' };
      const replaced = this.credentials.length;
      this.credentials = [credential];
      this.consumedSetupHash = setupHash;
      this.sessions.clear();
      this.connectArmedUntil = null;
      this.advanceEpoch();
      return { ok: true, replaced };
    }
    const sessionHash = (input as { sessionHash?: unknown }).sessionHash;
    if (sessionHash !== undefined) {
      const s = this.sessions.get(S512(sessionHash, 'sessionHash'));
      if (s === undefined || s.expiresAt <= this.now()) return { ok: false, reason: 'no_session' };
    }
    if (this.credentials.some((c) => c.id === credential.id)) return { ok: false, reason: 'duplicate' };
    if (this.credentials.length >= MAX_CREDENTIALS) return { ok: false, reason: 'too_many' };
    this.credentials.push(credential);
    return { ok: true, replaced: 0 };
  }

  async updateCredentialUse(id: string, counter: number): Promise<void> {
    this.enter('updateCredentialUse', [id, counter]);
    S512(id, 'id');
    num(counter, 'counter');
    const c = this.credentials.find((x) => x.id === id);
    if (c !== undefined) {
      c.counter = counter;
      c.lastUsedAt = this.now();
    }
  }

  async deleteCredential(id: string, keepSession?: string): Promise<boolean> {
    this.enter('deleteCredential', keepSession === undefined ? [id] : [id, keepSession]);
    S512(id, 'id');
    const i = this.credentials.findIndex((c) => c.id === id);
    if (i < 0 || this.credentials.length <= 1) return false;
    this.credentials.splice(i, 1);
    if (keepSession !== undefined) for (const k of [...this.sessions.keys()]) if (k !== keepSession) this.sessions.delete(k);
    return true;
  }

  // ----- owner sessions -----

  async createSession(tokenHash: string, csrfHash: string, ttlSec: number): Promise<void> {
    this.enter('createSession', [tokenHash, csrfHash, ttlSec]);
    S512(tokenHash, 'tokenHash');
    S512(csrfHash, 'csrfHash');
    if (num(ttlSec, 'ttlSec') === 0) throw invalidArg('ttlSec');
    this.sessions.set(tokenHash, { csrfHash, expiresAt: expiry(this.now(), ttlSec * 1000, 'ttlSec') });
  }

  async getSession(tokenHash: string): Promise<{ csrfHash: string; expiresAt: number } | null> {
    this.enter('getSession', [tokenHash]);
    const s = this.sessions.get(S512(tokenHash, 'tokenHash'));
    if (s === undefined) return null;
    if (s.expiresAt <= this.now()) {
      this.sessions.delete(tokenHash);
      return null;
    }
    return clone(s);
  }

  async deleteSession(tokenHash: string): Promise<void> {
    this.enter('deleteSession', [tokenHash]);
    this.sessions.delete(S512(tokenHash, 'tokenHash'));
  }

  // ----- leases -----

  async acquireLease(kind: AnyLeaseKind, holder: string, ttlMs: number, max: number): Promise<LeaseResult> {
    this.enter('acquireLease', [kind, holder, ttlMs, max]);
    keyArg(kind, isLeaseKind, 'kind');
    S512(holder, 'holder');
    if (num(ttlMs, 'ttlMs') === 0) throw invalidArg('ttlMs');
    if (num(max, 'max') === 0) throw invalidArg('max');
    const t = this.now();
    const exp = expiry(t, ttlMs, 'ttlMs');
    let m = this.leases.get(kind);
    if (m === undefined) {
      m = new Map();
      this.leases.set(kind, m);
    }
    for (const [h, exp] of m) if (exp <= t) m.delete(h);
    if (m.has(holder) || m.size < max) {
      m.set(holder, exp);
      return { granted: true };
    }
    let soonest = Infinity;
    for (const exp of m.values()) soonest = Math.min(soonest, exp - t);
    return { granted: false, retryAfterMs: Math.max(1, Math.ceil(soonest)) };
  }

  async releaseLease(kind: AnyLeaseKind, holder: string): Promise<void> {
    this.enter('releaseLease', [kind, holder]);
    keyArg(kind, isLeaseKind, 'kind');
    const h = S512(holder, 'holder');
    this.leases.get(kind)?.delete(h);
  }

  /** Live lease holders of a kind (test helper). */
  leaseHolders(kind: AnyLeaseKind): string[] {
    const t = this.now();
    return [...(this.leases.get(kind) ?? new Map<string, number>()).entries()].filter(([, e]) => e > t).map(([h]) => h);
  }

  // ----- quotas -----

  async consumeQuota(key: QuotaKey | ScopedQuotaKey, amount: number, limit: number, window: 'utc-day' | 'minute'): Promise<QuotaResult> {
    this.enter('consumeQuota', [key, amount, limit, window]);
    keyArg(key, (x) => isQuotaKey(x, 'utc-day') || isQuotaKey(x, 'minute'), 'key');
    num(amount, 'amount');
    num(limit, 'limit');
    oneOf(window, ['utc-day', 'minute'] as const, 'window');
    if (!isQuotaKey(key, window)) throw invalidArg('window');
    const k = `${key}\u0000${this.windowId(window)}`;
    const used = this.quotas.get(k) ?? 0;
    const allowed = used + amount <= limit;
    if (allowed && amount > 0) this.quotas.set(k, used + amount);
    return { allowed, used: allowed ? used + amount : used, limit };
  }

  /** Non-enforcing per-day count (mirror of BridgeState.countQuota): same counter as consumeQuota's 'utc-day' window. */
  async countQuota(key: DailyQuotaKey | ScopedDailyQuotaKey, amount: number): Promise<{ used: number }> {
    this.enter('countQuota', [key, amount]);
    keyArg(key, isDailyQuotaKey, 'key');
    num(amount, 'amount');
    const k = `${key}${SEP}${this.windowId('utc-day')}`;
    const used = this.quotas.get(k) ?? 0;
    if (amount === 0) return { used };
    const next = Math.min(Number.MAX_SAFE_INTEGER, used + amount);
    this.quotas.set(k, next);
    return { used: next };
  }

  /** Mirror of BridgeState.consumeQuotas: all-or-nothing over today's (UTC day) rows, shared with the single-key methods. */
  async consumeQuotas(items: readonly QuotaItem[]): Promise<QuotasResult> {
    this.enter('consumeQuotas', [items]);
    const list = quotaItemsArg(items);
    const day = this.windowId('utc-day');
    const used = list.map((it) => this.quotas.get(`${it.key}${SEP}${day}`) ?? 0);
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
      this.quotas.set(`${it.key}${SEP}${day}`, next);
      out.push(next);
    }
    return { allowed: true, used: out };
  }

  // ----- idempotency -----

  async idemBegin(key: string, tool: string, fingerprint: string): Promise<IdemBeginResult> {
    this.enter('idemBegin', [key, tool, fingerprint]);
    S512(key, 'key');
    S512(tool, 'tool');
    S512(fingerprint, 'fingerprint');
    const t = this.now();
    const r = this.idem.get(key);
    if (r === undefined || r.expiresAt <= t) {
      this.idem.set(key, { tool, fingerprint, state: 'in_progress', resultJson: null, expiresAt: t + IDEM_TTL_MS });
      return { state: 'new' };
    }
    if (r.tool !== tool || r.fingerprint !== fingerprint) return { state: 'mismatch' };
    if (r.state === 'done') return { state: 'done', resultJson: r.resultJson ?? 'null' };
    return { state: r.state };
  }

  async idemFinish(key: string, outcome: 'done' | 'unknown' | 'failed', resultJson?: string): Promise<void> {
    this.enter('idemFinish', [key, outcome, resultJson]);
    S512(key, 'key');
    oneOf(outcome, ['done', 'unknown', 'failed'] as const, 'outcome');
    if (outcome === 'done') str(resultJson, 'resultJson', 262_144, true);
    else if (resultJson !== undefined) str(resultJson, 'resultJson', 262_144, true);
    const r = this.idem.get(key);
    if (r === undefined) return;
    if (outcome === 'failed') this.idem.delete(key);
    else if (outcome === 'done') { r.state = 'done'; r.resultJson = resultJson!; }
    else r.state = 'unknown';
  }

  // ----- cache -----

  async cacheGet(key: AnyCacheKey): Promise<string | null> {
    this.enter('cacheGet', [key]);
    keyArg(key, isCacheKey, 'key');
    const e = this.cache.get(key);
    if (e === undefined) return null;
    if (e.expiresAt <= this.now()) {
      this.cache.delete(key);
      return null;
    }
    return e.value;
  }

  async cachePut(key: AnyCacheKey, value: string, ttlSec: number): Promise<void> {
    this.enter('cachePut', [key, value, ttlSec]);
    keyArg(key, isCacheKey, 'key');
    str(value, 'value', 524_288, true);
    if (num(ttlSec, 'ttlSec') === 0) throw invalidArg('ttlSec');
    this.cache.set(key, { value, expiresAt: expiry(this.now(), ttlSec * 1000, 'ttlSec') });
  }

  async cacheDelete(key: AnyCacheKey): Promise<void> {
    this.enter('cacheDelete', [key]);
    this.cache.delete(keyArg<AnyCacheKey>(key, isCacheKey, 'key'));
  }

  // ----- contact index -----

  private switchCollection(collection: string): void {
    if (this.cardIndexCollection !== collection) {
      this.cardIndex.clear();
      this.cardIndexCollection = collection;
    }
  }

  async cardIndexGet(collection: string): Promise<CardIndexEntry[]> {
    this.enter('cardIndexGet', [collection]);
    S2048(collection, 'collection');
    // Entries stored for another collection are deleted on read.
    this.switchCollection(collection);
    return clone([...this.cardIndex.values()].sort((a, b) => (a.href < b.href ? -1 : a.href > b.href ? 1 : 0)));
  }

  async cardIndexApply(collection: string, upserts: CardIndexEntry[], deleteHrefs: string[]): Promise<void> {
    this.enter('cardIndexApply', [collection, upserts, deleteHrefs]);
    S2048(collection, 'collection');
    if (!Array.isArray(upserts) || !Array.isArray(deleteHrefs) || upserts.length + deleteHrefs.length > 500) throw invalidArg('upserts/deleteHrefs');
    for (const u of upserts) {
      if (u === null || typeof u !== 'object') throw invalidArg('upsert');
      S2048(u.href, 'upsert.href');
      S512(u.etag, 'upsert.etag');
      str(u.summaryJson, 'upsert.summaryJson', 65_536);
    }
    for (const h of deleteHrefs) S2048(h, 'deleteHref');
    this.switchCollection(collection);
    for (const h of deleteHrefs) this.cardIndex.delete(h);
    for (const u of upserts) this.cardIndex.set(u.href, { href: u.href, etag: u.etag, summaryJson: u.summaryJson });
  }

  // ----- audit -----

  private pruneRetention(): void {
    const cutoff = this.now() - RETENTION_MS;
    for (let i = this.audit.length - 1; i >= 0; i--) if (this.audit[i]!.at <= cutoff) this.audit.splice(i, 1);
    for (let i = this.backups.length - 1; i >= 0; i--) if (this.backups[i]!.meta.at <= cutoff) this.backups.splice(i, 1);
  }

  async recordAudit(e: Omit<AuditEntry, 'at' | 'account'> & AccountArg): Promise<void> {
    this.enter('recordAudit', [e]);
    if (e === null || typeof e !== 'object') throw invalidArg('audit');
    S512(e.cid, 'cid');
    S512(e.tool, 'tool');
    if (e.outcome !== 'ok' && !ERROR_CODES.has(e.outcome)) throw invalidArg('outcome');
    if (!Array.isArray(e.targets) || e.targets.length > 50) throw invalidArg('targets');
    for (const t of e.targets) S2048(t, 'targets[]');
    if (e.decision !== null) str(e.decision, 'decision', 64);
    const account = optionalAccountArg(e.account);
    this.pruneRetention();
    this.audit.push({ at: this.now(), cid: e.cid, tool: e.tool, outcome: e.outcome, targets: [...e.targets], decision: e.decision,
      ...(account !== null ? { account } : {}) });
    // Storage bound, as in the real object: at most LIMITS.auditMaxRows rows, the oldest beyond it dropped.
    if (this.audit.length > LIMITS.auditMaxRows) this.audit.splice(0, this.audit.length - LIMITS.auditMaxRows);
  }

  async listAudit(limit: number): Promise<AuditEntry[]> {
    this.enter('listAudit', [limit]);
    if (num(limit, 'limit') > 500) throw invalidArg('limit');
    this.pruneRetention();
    return clone([...this.audit].reverse().slice(0, limit));
  }

  /** The audit table's `seq` (insertion number) of each stored row, stamped on first sight in array order (the array is the
   *  insertion order), so a row keeps its number between calls; rows seeded straight into `audit` are numbered the same way. */
  private readonly auditSeqs = new WeakMap<object, number>();
  private auditLastSeq = 0;

  /** Mirror of BridgeState.auditQuery (S3): the same argument grammar, the same exact matching, the same 5,000-row window. */
  async auditQuery(filter: { tool: string | null; account: string | null; outcome: string | null }, beforeSeq: number | null,
    limit: number): Promise<{ rows: (AuditEntry & { seq: number })[]; scannedTo: number | null; scannedToAt: number | null }> {
    this.enter('auditQuery', [filter, beforeSeq, limit]);
    const AUDIT_SCAN_ROWS = 5000;
    const AUDIT_PAGE_MAX = 100;
    if (filter === null || typeof filter !== 'object' || Array.isArray(filter)) throw invalidArg('filter');
    const proto = Object.getPrototypeOf(filter) as unknown;
    const f = filter as unknown as Record<string, unknown>;
    if ((proto !== Object.prototype && proto !== null) || Object.keys(f).length !== 3
      || !Object.hasOwn(f, 'tool') || !Object.hasOwn(f, 'account') || !Object.hasOwn(f, 'outcome')) throw invalidArg('filter');
    const tool = f.tool === null ? null
      : keyArg<string>(f.tool, (v) => typeof v === 'string' && /^[a-z][a-z0-9_]{0,40}$/.test(v), 'filter.tool');
    const account = f.account === null ? null : accountArg(f.account, 'filter.account');
    const outcome = f.outcome === null ? null
      : keyArg<string>(f.outcome, (v) => typeof v === 'string' && (v === 'ok' || v === 'failed' || ERROR_CODES.has(v)), 'filter.outcome');
    if (beforeSeq !== null && !(Number.isSafeInteger(beforeSeq) && beforeSeq >= 1)) throw invalidArg('beforeSeq');
    if (!(Number.isSafeInteger(limit) && limit >= 1 && limit <= AUDIT_PAGE_MAX)) throw invalidArg('limit');
    this.pruneRetention();
    for (const row of this.audit) if (!this.auditSeqs.has(row)) this.auditSeqs.set(row, ++this.auditLastSeq);
    const toolMatches = (col: string): boolean => {
      if (tool === null || col === tool) return true;
      const slash = col.indexOf('/');
      return slash >= 0 && (col.slice(0, slash) === tool || col.slice(slash + 1) === tool);
    };
    const matches = (e: AuditEntry): boolean =>
      toolMatches(e.tool)
      && (account === null || (account === LEGACY_STORAGE_ACCOUNT ? e.account === undefined : e.account === account))
      && (outcome === null || (outcome === 'failed' ? e.outcome !== 'ok' : e.outcome === outcome));
    const upper = beforeSeq ?? Number.MAX_SAFE_INTEGER;
    const rows: (AuditEntry & { seq: number })[] = [];
    let examined = 0;
    let lowest: number | null = null;
    let lowestIndex = -1;
    for (let i = this.audit.length - 1; i >= 0; i--) {
      const e = this.audit[i]!;
      const seq = this.auditSeqs.get(e)!;
      if (seq >= upper) continue;
      if (++examined > AUDIT_SCAN_ROWS) break;
      lowest = seq;
      lowestIndex = i;
      if (matches(e)) {
        rows.push({ seq, ...clone(e) });
        if (rows.length === limit) break;
      }
    }
    // null once the oldest stored row was examined: nothing is left below `lowest` (the array is in seq order).
    const more = lowest !== null && lowestIndex > 0;
    return { rows, scannedTo: more ? lowest : null, scannedToAt: more ? this.audit[lowestIndex]!.at : null };
  }

  // ----- backups -----

  async putBackup(b: { cid: string; kind: BackupKind; target: string; op: 'update' | 'delete'; body: string } & AccountArg): Promise<number> {
    this.enter('putBackup', [b]);
    if (b === null || typeof b !== 'object') throw invalidArg('backup');
    S512(b.cid, 'cid');
    oneOf(b.kind, BACKUP_KINDS, 'kind');
    S2048(b.target, 'target');
    oneOf(b.op, ['update', 'delete'] as const, 'op');
    str(b.body, 'body', 1_000_000, true);
    const account = optionalAccountArg(b.account);
    const bytes = new TextEncoder().encode(b.body).byteLength;
    this.pruneRetention();
    // Storage bound, as in the real object: refused (nothing stored, the id counter untouched) beyond the total.
    if (this.backupBytes() + bytes > LIMITS.backupMaxTotalBytes) throw new Error('fake-state: backup store full');
    const id = this.nextBackupId++;
    const meta: BackupMeta = { id, at: this.now(), cid: b.cid, kind: b.kind, target: b.target, op: b.op, bytes,
      ...(account !== null ? { account } : {}) };
    this.backups.push({ meta, body: b.body });
    return id;
  }

  private backupBytes(): number {
    return this.backups.reduce((n, x) => n + x.meta.bytes, 0);
  }

  async listBackups(limit: number): Promise<BackupMeta[]> {
    this.enter('listBackups', [limit]);
    if (num(limit, 'limit') > 500) throw invalidArg('limit');
    this.pruneRetention();
    return clone([...this.backups].reverse().slice(0, limit).map((x) => x.meta));
  }

  async getBackup(id: number): Promise<{ meta: BackupMeta; body: string } | null> {
    this.enter('getBackup', [id]);
    num(id, 'id');
    this.pruneRetention();
    const b = this.backups.find((x) => x.meta.id === id);
    return b === undefined ? null : clone(b);
  }

  // ----- auth-boundary review additions (mirror BridgeState exactly) -----

  /** The grant clock's next value: the wall clock, but strictly above every stamp and epoch issued so far. */
  private nextGrantClock(): number {
    return Math.max(this.now(), this.grantClock + 1);
  }

  private advanceEpoch(): number {
    const e = this.nextGrantClock();
    this.grantsNotBefore = e;
    this.grantClock = e;
    return e;
  }

  async getChallengeKey(): Promise<string> {
    this.enter('getChallengeKey', []);
    if (this.challengeKey === null) {
      const b = new Uint8Array(32);
      crypto.getRandomValues(b);
      this.challengeKey = b64urlEncode(b);
    }
    return this.challengeKey;
  }

  async claimUse(kind: UseKind, key: string, ttlSec: number): Promise<boolean> {
    this.enter('claimUse', [kind, key, ttlSec]);
    const ns = `use:${oneOf(kind, USE_KINDS, 'kind')}`;
    S512(key, 'key');
    if (num(ttlSec, 'ttlSec') === 0) throw invalidArg('ttlSec');
    const k = `${ns}${SEP}${key}`;
    const exp = this.claims.get(k);
    if (exp !== undefined && exp > this.now()) return false;
    this.claims.set(k, expiry(this.now(), ttlSec * 1000, 'ttlSec'));
    return true;
  }

  async takeConnectArmForGrant(): Promise<ConnectArmTake> {
    this.enter('takeConnectArmForGrant', []);
    const live = this.connectArmedUntil !== null && this.connectArmedUntil > this.now();
    this.connectArmedUntil = null;
    if (!live) return { armed: false };
    const grantedAt = this.nextGrantClock();
    this.grantClock = grantedAt;
    return { armed: true, grantedAt };
  }

  async advanceGrantsNotBefore(): Promise<number> {
    this.enter('advanceGrantsNotBefore', []);
    return this.advanceEpoch();
  }

  // ----- storage-bounds review addition (mirror BridgeState exactly) -----

  async storageStats(): Promise<StorageStats> {
    this.enter('storageStats', []);
    this.pruneRetention();
    return {
      auditRows: this.audit.length, auditMaxRows: LIMITS.auditMaxRows,
      backups: this.backups.length, backupBytes: this.backupBytes(), backupMaxBytes: LIMITS.backupMaxTotalBytes,
      // Mirrors a real object at schema v6 (v4, v5 and v6 all record min_reader 3) running v6 code. The shared storageStats
      // suite (test/unit/state/backup.test.ts) pins both variants to SCHEMA_VERSION, so the two cannot drift apart.
      schemaVersion: 6, minReader: 3, codeVersion: 6,
    };
  }

  // ----- linked work mail accounts (mirror BridgeState exactly) -----

  async linkedGet(provider: LinkedProviderKey): Promise<LinkedAccountRecord | null> {
    this.enter('linkedGet', [provider]);
    const p = oneOf(provider, LINKED_PROVIDER_KEYS, 'provider');
    const r = this.linked.get(p);
    return r === undefined ? null : clone(r);
  }

  async linkedPut(provider: LinkedProviderKey, address: string, sealed: string): Promise<LinkedAccountInfo> {
    this.enter('linkedPut', [provider, address, sealed]);
    const p = oneOf(provider, LINKED_PROVIDER_KEYS, 'provider');
    str(address, 'address', 254);
    if (typeof sealed !== 'string' || !SEALED_RE.test(sealed)) throw invalidArg('sealed');
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    const t = this.now();
    const info: LinkedAccountInfo = { provider: p, address, linkId: b64urlEncode(b), linkedAt: t, updatedAt: t };
    this.linked.set(p, { ...info, sealed });
    return clone(info);
  }

  async linkedRotate(provider: LinkedProviderKey, linkId: string, sealed: string): Promise<boolean> {
    this.enter('linkedRotate', [provider, linkId, sealed]);
    const p = oneOf(provider, LINKED_PROVIDER_KEYS, 'provider');
    if (typeof linkId !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(linkId)) throw invalidArg('linkId');
    if (typeof sealed !== 'string' || !SEALED_RE.test(sealed)) throw invalidArg('sealed');
    const r = this.linked.get(p);
    if (r === undefined || r.linkId !== linkId) return false;
    this.linked.set(p, { ...r, sealed, updatedAt: this.now() });
    return true;
  }

  async linkedDelete(provider: LinkedProviderKey): Promise<boolean> {
    this.enter('linkedDelete', [provider]);
    const p = oneOf(provider, LINKED_PROVIDER_KEYS, 'provider');
    return this.linked.delete(p);
  }

  async linkedList(): Promise<LinkedAccountInfo[]> {
    this.enter('linkedList', []);
    return LINKED_PROVIDER_KEYS.flatMap((p) => {
      const r = this.linked.get(p);
      if (r === undefined) return [];
      const { sealed: _sealed, ...info } = r;
      return [clone(info)];
    });
  }

  // ----- schema v4: per-account circuits and health (mirror BridgeState exactly; icloud uses `circuit` above) -----

  private circuitRoom(account: string): void {
    if (account === LEGACY_STORAGE_ACCOUNT) return;
    const others = [...this.circuits.keys()].filter((a) => a !== LEGACY_STORAGE_ACCOUNT).length;
    if (others >= MAX_CIRCUIT_ROWS - 1) throw new Error('fake-state: circuit store full');
  }

  async checkCircuitFor(account: string, fingerprint: string): Promise<CircuitState> {
    this.enter('checkCircuitFor', [account, fingerprint]);
    const a = accountArg(account);
    const fp = S512(fingerprint, 'fingerprint');
    if (a === LEGACY_STORAGE_ACCOUNT) {
      if (this.circuit.open && fp !== this.circuitFingerprint) {
        this.circuit = { open: false, consecutiveFailures: 0, openedAt: null };
        this.circuitFingerprint = fp;
      }
      return clone(this.circuit);
    }
    const r = this.circuits.get(a);
    if (r === undefined) return { open: false, consecutiveFailures: 0, openedAt: null };
    if (r.circuit.open && fp !== r.fp) {
      r.circuit = { open: false, consecutiveFailures: 0, openedAt: null };
      r.fp = fp;
    }
    return clone(r.circuit);
  }

  async noteAuthFor(account: string, outcome: 'ok' | 'failed' | 'app_rejected', fingerprint: string): Promise<CircuitState> {
    this.enter('noteAuthFor', [account, outcome, fingerprint]);
    const a = accountArg(account);
    const oa = oneOf(outcome, ['ok', 'failed', 'app_rejected'] as const, 'outcome');
    const fp = S512(fingerprint, 'fingerprint');
    const t = this.now();
    let r = this.circuits.get(a);
    if (r === undefined) {
      this.circuitRoom(a);
      r = { circuit: { open: false, consecutiveFailures: 0, openedAt: null }, fp: null, lastOkAt: null, lastErrorCode: null, lastErrorAt: null };
      this.circuits.set(a, r);
    }
    if (oa === 'app_rejected') {
      // Health only: the breaker, its fingerprint and lastOkAt are untouched (the real object's rule).
      r.lastErrorCode = 'app_credentials_rejected';
      r.lastErrorAt = t;
      return clone(a === LEGACY_STORAGE_ACCOUNT ? this.circuit : r.circuit);
    }
    const o: 'ok' | 'failed' = oa;
    if (o === 'ok') r.lastOkAt = t;
    else { r.lastErrorCode = 'upstream_auth_failed'; r.lastErrorAt = t; }
    if (a === LEGACY_STORAGE_ACCOUNT) {
      this.circuit = breakerAfter(this.circuit, this.circuitFingerprint, o, fp, t);
      this.circuitFingerprint = fp;
      return clone(this.circuit);
    }
    r.circuit = breakerAfter(r.circuit, r.fp, o, fp, t);
    r.fp = fp;
    return clone(r.circuit);
  }

  async resetCircuitFor(account: string): Promise<void> {
    this.enter('resetCircuitFor', [account]);
    const a = accountArg(account);
    if (a === LEGACY_STORAGE_ACCOUNT) {
      this.circuit = { open: false, consecutiveFailures: 0, openedAt: null };
      return;
    }
    const r = this.circuits.get(a);
    if (r !== undefined) r.circuit = { open: false, consecutiveFailures: 0, openedAt: null };
  }

  async healthFor(accounts: readonly string[]): Promise<AccountHealth[]> {
    this.enter('healthFor', [accounts]);
    return accountsArg(accounts).map((a): AccountHealth => {
      const r = this.circuits.get(a);
      const circuit = a === LEGACY_STORAGE_ACCOUNT ? this.circuit : (r?.circuit ?? { open: false, consecutiveFailures: 0, openedAt: null });
      return clone({ account: a, circuit, lastOkAt: r?.lastOkAt ?? null, lastErrorCode: r?.lastErrorCode ?? null, lastErrorAt: r?.lastErrorAt ?? null });
    });
  }

  // ----- schema v4: per-account OAuth links (mirror BridgeState exactly; `linked` is never touched) -----

  async linkGet(account: string): Promise<LinkRecord | null> {
    this.enter('linkGet', [account]);
    const r = this.links.get(linkAccountArg(account));
    return r === undefined ? null : clone(r);
  }

  async linkPut(account: string, provider: LinkProvider, address: string, sealed: string, scopes: string[]): Promise<LinkInfo> {
    this.enter('linkPut', [account, provider, address, sealed, scopes]);
    const a = linkAccountArg(account);
    const p = oneOf(provider, LINK_PROVIDERS, 'provider');
    str(address, 'address', 254);
    sealedArg(sealed);
    const sc = scopesArg(scopes);
    if (!this.links.has(a) && this.links.size >= MAX_LINK_ROWS) throw new Error('fake-state: link store full');
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    const t = this.now();
    const info: LinkInfo = { account: a, provider: p, address, linkId: b64urlEncode(b), scopes: sc, linkedAt: t, updatedAt: t };
    this.links.set(a, { ...info, sealed });
    return clone(info);
  }

  async linkRotate(account: string, linkId: string, sealed: string): Promise<boolean> {
    this.enter('linkRotate', [account, linkId, sealed]);
    const a = linkAccountArg(account);
    const id = linkIdArg(linkId);
    sealedArg(sealed);
    const r = this.links.get(a);
    if (r === undefined || r.linkId !== id) return false;
    this.links.set(a, { ...r, sealed, updatedAt: this.now() });
    return true;
  }

  async linkDelete(account: string, linkId?: string): Promise<boolean> {
    this.enter('linkDelete', [account, linkId]);
    const a = linkAccountArg(account);
    const id = linkId === undefined ? null : linkIdArg(linkId);
    const r = this.links.get(a);
    if (r === undefined || (id !== null && r.linkId !== id)) return false;
    return this.links.delete(a);
  }

  async linkList(): Promise<LinkInfo[]> {
    this.enter('linkList', []);
    return [...this.links.keys()].sort().map((a) => {
      const { sealed: _sealed, ...info } = this.links.get(a)!;
      return clone(info);
    });
  }

  // ----- schema v4: per-account contact index (mirror BridgeState exactly; icloud uses `cardIndex` above) -----

  private index2For(account: string, collection: string): Map<string, CardIndexEntry> {
    let e = this.cardIndex2.get(account);
    if (e === undefined || e.collection !== collection) {
      e = { collection, entries: new Map() };
      this.cardIndex2.set(account, e);
    }
    return e.entries;
  }

  async cardIndex2Get(account: string, collection: string): Promise<CardIndexEntry[]> {
    this.enter('cardIndex2Get', [account, collection]);
    const a = accountArg(account);
    S2048(collection, 'collection');
    let entries: Map<string, CardIndexEntry>;
    if (a === LEGACY_STORAGE_ACCOUNT) {
      this.switchCollection(collection);
      entries = this.cardIndex;
    } else {
      entries = this.index2For(a, collection);
    }
    return clone([...entries.values()].sort((x, y) => (x.href < y.href ? -1 : x.href > y.href ? 1 : 0)));
  }

  async cardIndex2Apply(account: string, collection: string, upserts: CardIndexEntry[], deleteHrefs: string[]): Promise<void> {
    this.enter('cardIndex2Apply', [account, collection, upserts, deleteHrefs]);
    const a = accountArg(account);
    S2048(collection, 'collection');
    const { ups, dels } = cardIndexOpsArg(upserts, deleteHrefs);
    let entries: Map<string, CardIndexEntry>;
    if (a === LEGACY_STORAGE_ACCOUNT) {
      this.switchCollection(collection);
      entries = this.cardIndex;
    } else {
      // Storage bound, as in BridgeState: a new account is refused once 64 other accounts hold rows.
      const holds = (k: string): boolean => (this.cardIndex2.get(k)?.entries.size ?? 0) > 0;
      if (!holds(a) && [...this.cardIndex2.keys()].filter((k) => k !== a && holds(k)).length >= MAX_INDEX_ACCOUNTS) {
        throw new Error('fake-state: contact index store full');
      }
      entries = this.index2For(a, collection);
    }
    for (const h of dels) entries.delete(h);
    for (const u of ups) entries.set(u.href, u);
  }

  // ----- schema v4 `cursors` (mirror BridgeState exactly) -----

  async cursorPut(grant: string, tool: string, qhash: string, state: string): Promise<string> {
    this.enter('cursorPut', [grant, tool, qhash, state]);
    const g = S512(grant, 'grant');
    const tl = S512(tool, 'tool');
    const q = S512(qhash, 'qhash');
    const s = str(state, 'state', MAX_CURSOR_STATE);
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    const handle = b64urlEncode(b);
    this.cursors.set(handle, { grant: g, tool: tl, qhash: q, state: s, expiresAt: expiry(this.now(), CURSOR_TTL_MS, 'expiry') });
    // Storage bound: the oldest rows beyond MAX_CURSOR_ROWS go, never the row just written. Expired rows are only removed by
    // eviction here (the real object also sweeps them in its alarm; cursorTake ignores them either way).
    const excess = [...this.cursors.entries()].filter(([h]) => h !== handle)
      .sort((x, y) => x[1].expiresAt - y[1].expiresAt).slice(0, Math.max(0, this.cursors.size - MAX_CURSOR_ROWS));
    for (const [h] of excess) this.cursors.delete(h);
    return handle;
  }

  async cursorTake(handle: string, grant: string, tool: string, qhash: string): Promise<string | null> {
    this.enter('cursorTake', [handle, grant, tool, qhash]);
    const h = S512(handle, 'handle');
    const g = S512(grant, 'grant');
    const tl = S512(tool, 'tool');
    const q = S512(qhash, 'qhash');
    const r = this.cursors.get(h);
    return r !== undefined && r.grant === g && r.tool === tl && r.qhash === q && r.expiresAt > this.now() ? r.state : null;
  }

  // ----- schema v4 `grant_views` (D6b; mirror BridgeState exactly; no caller until D7a) -----

  /** `${grant}\u0000${configHash}` → row; `seq` stands in for the real table's rowid (insertion order of a NEW row). */
  readonly grantViews = new Map<string, { grant: string; configHash: string; view: string; at: number; seq: number }>();
  private grantViewSeq = 0;

  /** The oldest rows of `rows` (by `at`, then `seq`), `n` of them. */
  private static oldestGrantViews<R extends { at: number; seq: number }>(rows: R[], n: number): R[] {
    return rows.sort((x, y) => (x.at - y.at) || (x.seq - y.seq)).slice(0, Math.max(0, n));
  }

  async grantViewPut(grant: string, configHash: string, view: string): Promise<void> {
    this.enter('grantViewPut', [grant, configHash, view]);
    const g = keyArg<string>(grant, (x) => typeof x === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(x), 'grant');
    const h = keyArg<string>(configHash, (x) => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x), 'configHash');
    const v = str(view, 'view', 16_384);
    try {
      JSON.parse(v);
    } catch {
      throw invalidArg('view');
    }
    const k = `${g}\u0000${h}`;
    const t = this.now();
    const old = this.grantViews.get(k);
    this.grantViews.set(k, { grant: g, configHash: h, view: v, at: t, seq: old === undefined ? ++this.grantViewSeq : old.seq });
    const others = (r: { grant: string; configHash: string }): boolean => !(r.grant === g && r.configHash === h);
    const mine = [...this.grantViews.values()].filter((r) => r.grant === g);
    for (const r of FakeState.oldestGrantViews(mine.filter(others), mine.length - 8)) this.grantViews.delete(`${r.grant}\u0000${r.configHash}`);
    const all = [...this.grantViews.values()];
    for (const r of FakeState.oldestGrantViews(all.filter(others), all.length - 1_024)) this.grantViews.delete(`${r.grant}\u0000${r.configHash}`);
  }

  async grantViewGet(grant: string, configHash: string | null): Promise<{ configHash: string; view: string; at: number } | null> {
    this.enter('grantViewGet', [grant, configHash]);
    const g = keyArg<string>(grant, (x) => typeof x === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(x), 'grant');
    const h = configHash === null ? null : keyArg<string>(configHash, (x) => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x), 'configHash');
    const r = h === null
      ? [...this.grantViews.values()].filter((x) => x.grant === g).sort((x, y) => (y.at - x.at) || (y.seq - x.seq))[0]
      : this.grantViews.get(`${g}\u0000${h}`);
    if (r === undefined) return null;
    r.at = this.now();
    return { configHash: r.configHash, view: r.view, at: r.at };
  }

  /** The real object's alarm sweep of grant views (rows unused for 400 days, at most 1,000 per run): a test helper. */
  sweepGrantViews(): number {
    const cutoff = this.now() - 400 * 86_400_000;
    const stale = [...this.grantViews.values()].filter((r) => r.at <= cutoff).slice(0, 1_000);
    for (const r of stale) this.grantViews.delete(`${r.grant}\u0000${r.configHash}`);
    return stale.length;
  }

  // ----- schema v6 `settings_revs` (Run 2 S1a; mirror BridgeState exactly; no caller until S1b) -----

  /** The kept revisions, oldest first (the real table, ordered by rev). */
  readonly settingsRevs: { rev: number; at: number; doc: string; summary: string; undoOf: number | null }[] = [];

  private settingsHeadRev(): number {
    return this.settingsRevs.length === 0 ? 0 : this.settingsRevs[this.settingsRevs.length - 1]!.rev;
  }

  async settingsGet(knownRev: number): Promise<SettingsGetResult> {
    this.enter('settingsGet', [knownRev]);
    const known = intArg(knownRev, 'knownRev', -1);
    const rev = this.settingsHeadRev();
    if (rev === known) return { rev, unchanged: true };
    const r = this.settingsRevs[this.settingsRevs.length - 1];
    return r === undefined ? { rev: 0, at: 0, doc: '' } : { rev: r.rev, at: r.at, doc: r.doc };
  }

  async settingsApply(expectRev: number, doc: string, summary: string, undoOf: number | null): Promise<SettingsApplyResult> {
    this.enter('settingsApply', [expectRev, doc, summary, undoOf]);
    const expected = intArg(expectRev, 'expectRev', 0);
    const d = settingsDocArg(doc);
    const s = summaryArg(summary);
    const u = undoOf === null ? null : intArg(undoOf, 'undoOf', 1);
    const head = this.settingsHeadRev();
    if (head !== expected) return { ok: false, rev: head };
    if (u !== null && !this.settingsRevs.some((r) => r.rev === u)) throw invalidArg('undoOf');
    const rev = head + 1;
    const at = this.now();
    this.settingsRevs.push({ rev, at, doc: d, summary: s, undoOf: u });
    if (this.settingsRevs.length > MAX_SETTINGS_REVS) this.settingsRevs.splice(0, this.settingsRevs.length - MAX_SETTINGS_REVS);
    return { ok: true, rev, at };
  }

  async settingsHistory(limit: number, beforeRev: number | null): Promise<SettingsHistoryEntry[]> {
    this.enter('settingsHistory', [limit, beforeRev]);
    const n = intArg(limit, 'limit', 1);
    if (n > MAX_SETTINGS_REVS) throw invalidArg('limit');
    const before = beforeRev === null ? null : intArg(beforeRev, 'beforeRev', 0);
    return [...this.settingsRevs].reverse().filter((r) => before === null || r.rev < before).slice(0, n)
      .map((r): SettingsHistoryEntry => ({ rev: r.rev, at: r.at, summary: r.summary, undoOf: r.undoOf, bytes: new TextEncoder().encode(r.doc).byteLength }));
  }

  async settingsRevision(rev: number): Promise<SettingsRevision | null> {
    this.enter('settingsRevision', [rev]);
    const v = intArg(rev, 'rev', 0);
    const r = this.settingsRevs.find((x) => x.rev === v);
    return r === undefined ? null : clone(r);
  }

  // ----- schema v6 `sealed_secrets` (mirror BridgeState exactly; no caller until S1b) -----

  /** Sealed secrets by name. */
  readonly sealedSecrets = new Map<string, { sealed: string; at: number }>();

  async secretPut(name: string, sealed: string): Promise<SealedSecretInfo> {
    this.enter('secretPut', [name, sealed]);
    const n = secretNameArg(name);
    const s = sealedSecretArg(sealed);
    if (!this.sealedSecrets.has(n) && this.sealedSecrets.size >= MAX_SEALED_SECRET_ROWS) throw new Error('fake-state: secret store full');
    const at = this.now();
    this.sealedSecrets.set(n, { sealed: s, at });
    return { name: n, at };
  }

  async secretGet(name: string): Promise<{ sealed: string; at: number } | null> {
    this.enter('secretGet', [name]);
    const r = this.sealedSecrets.get(secretNameArg(name));
    return r === undefined ? null : clone(r);
  }

  async secretDelete(name: string): Promise<boolean> {
    this.enter('secretDelete', [name]);
    return this.sealedSecrets.delete(secretNameArg(name));
  }

  async secretList(): Promise<SealedSecretInfo[]> {
    this.enter('secretList', []);
    return [...this.sealedSecrets.keys()].sort().map((n) => ({ name: n, at: this.sealedSecrets.get(n)!.at }));
  }

  // ----- schema v6 additions over the v4 per-account rows (mirror BridgeState exactly; no caller until S1b) -----

  async accountPurge(account: string): Promise<AccountPurgeCounts> {
    this.enter('accountPurge', [account]);
    const a = linkAccountArg(account);
    const quotaKeys = new Set(accountQuotaKeys(a));
    const prefix = accountCachePrefix(a);
    const quotaRows = [...this.quotas.keys()].filter((k) => quotaKeys.has(k.slice(0, k.indexOf(SEP))));
    const cacheRows = [...this.cache.keys()].filter((k) => k.startsWith(prefix));
    // `<tool>:<account>:<key>` by the row's own tool and an exact prefix (BridgeState's substr compare).
    const idemRows = [...this.idem].filter(([k, r]) => k.startsWith(`${r.tool}:${a}:`)).map(([k]) => k);
    // `acct:<account>` or `acct:<account>:…` (BridgeState's exact name / prefix compare; `work` never matches `acct:work2`).
    const secretRows = [...this.sealedSecrets.keys()].filter((k) => k === `acct:${a}` || k.startsWith(`acct:${a}:`));
    const out: AccountPurgeCounts = {
      links: this.links.has(a) ? 1 : 0, circuits: this.circuits.has(a) ? 1 : 0, index: this.cardIndex2.get(a)?.entries.size ?? 0,
      quotas: quotaRows.length, cache: cacheRows.length, idempotency: idemRows.length, secrets: secretRows.length,
    };
    this.links.delete(a);
    this.circuits.delete(a);
    this.cardIndex2.delete(a);
    for (const k of quotaRows) this.quotas.delete(k);
    for (const k of cacheRows) this.cache.delete(k);
    for (const k of idemRows) this.idem.delete(k);
    for (const k of secretRows) this.sealedSecrets.delete(k);
    return out;
  }

  async linkScopesSet(account: string, linkId: string, scopes: string[]): Promise<boolean> {
    this.enter('linkScopesSet', [account, linkId, scopes]);
    const a = linkAccountArg(account);
    const id = linkIdArg(linkId);
    const sc = denseScopesArg(scopes);
    const r = this.links.get(a);
    if (r === undefined || r.linkId !== id) return false;
    this.links.set(a, { ...r, scopes: sc, updatedAt: this.now() });
    return true;
  }
}
