// Per-account circuit, lease, login-quota, cache and contact-index helpers over the Durable Object (GATEWAY-P4b plan §3,
// §4(d); GATEWAY-CONTRACTS C§11). Keys come from `storageKeyFor` and every call goes through `stateCall`, so:
//  - the legacy account `icloud` keeps today's keys byte for byte: lease kinds `imap`/`smtp`, the login quota
//    `imap-logins`, the cache keys `mail:folders`, `dav:caldav`, `dav:carddav`; and its circuit and contact index use
//    the schema-v4 methods under the legacy alias (`checkCircuitFor('icloud', …)`, `noteAuthFor('icloud', …)`,
//    `resetCircuitFor('icloud')`, `cardIndex2Get/Apply('icloud', …)`), which run today's SQL on today's rows;
//  - every other account gets suffixed keys (`imap@<id>`, `imap-logins@a:<id>`, `c:<id>:<key>`) and its own rows;
//  - a method the Durable Object lacks (deploy skew) is internal{state_method_missing} and is NEVER swallowed or turned
//    into internal{state_unavailable}: every helper here rethrows it unchanged.
// No I/O at module load.
import { BridgeError } from '../core/errors';
import type { Logger } from '../core/log';
import { stateCall } from '../core/state';
import type {
  AccountLeaseKind, BridgeStateApi, CacheKey, CardIndexEntry, CircuitState, LeaseKind, LeaseResult, QuotaKey, QuotaResult,
  ScopedCacheKey, ScopedQuotaKey,
} from '../core/state';
import { storageKeyFor } from '../state/state-keys';
import type { AccountId } from './contract';

/** The account whose storage keeps today's bare keys (GATEWAY-DESIGN §13.5). */
export const LEGACY_ACCOUNT: AccountId = 'icloud';

export type LeaseService = 'imap' | 'smtp';
/** The upstream named in log records (the logger's closed set). */
export type CircuitUpstream = 'imap' | 'smtp' | 'caldav' | 'carddav';

// ---------------------------------------------------------------------------------------------------------------------
// Keys (pure; throw on an invalid account id, as storageKeyFor does)

/** `imap` / `smtp` for icloud, `imap@<account>` / `smtp@<account>` otherwise. */
export function leaseKindFor(account: AccountId, svc: LeaseService): LeaseKind | AccountLeaseKind {
  return storageKeyFor(account, { lease: svc }) as LeaseKind | AccountLeaseKind;
}

/** `imap-logins` for icloud, `imap-logins@a:<account>` otherwise (a per-minute quota). */
export function loginQuotaKeyFor(account: AccountId): QuotaKey | ScopedQuotaKey {
  return storageKeyFor(account, { logins: true }) as QuotaKey | ScopedQuotaKey;
}

/** A legacy cache key (`mail:folders`, `dav:caldav`, `dav:carddav`) stays bare for icloud; anything else is `c:<account>:<key>`. */
export function cacheKeyFor(account: AccountId, key: string): CacheKey | ScopedCacheKey {
  return storageKeyFor(account, { cache: key }) as CacheKey | ScopedCacheKey;
}

// ---------------------------------------------------------------------------------------------------------------------
// Errors

/** True for internal{state_method_missing} (stateCall's deploy-skew error). */
export function isStateMethodMissing(e: unknown): e is BridgeError {
  return e instanceof BridgeError && e.code === 'internal' && e.detail.reason === 'state_method_missing';
}

/**
 * The fail-closed error for a Durable Object failure before the upstream is contacted: state_method_missing unchanged,
 * anything else internal{state_unavailable} (today's mapping in src/mail/session.ts).
 */
export function stateFailure(e: unknown): BridgeError {
  return isStateMethodMissing(e) ? e : new BridgeError('internal', { reason: 'state_unavailable' });
}

function errName(e: unknown): string {
  return e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
    ? (e as { constructor: { name: string } }).constructor.name : typeof e;
}

// ---------------------------------------------------------------------------------------------------------------------
// Raw per-account calls: exactly one stateCall each; every error propagates unchanged.

export function checkCircuitFor(state: BridgeStateApi, account: AccountId, fingerprint: string): Promise<CircuitState> {
  return stateCall(state, 'checkCircuitFor', account, fingerprint);
}

export function noteAuthFor(state: BridgeStateApi, account: AccountId, outcome: 'ok' | 'failed', fingerprint: string): Promise<CircuitState> {
  return stateCall(state, 'noteAuthFor', account, outcome, fingerprint);
}

export function resetCircuitFor(state: BridgeStateApi, account: AccountId): Promise<void> {
  return stateCall(state, 'resetCircuitFor', account);
}

/** One lease of `svc` for `account` (no waiting: the caller owns the retry loop). */
export function acquireLeaseFor(state: BridgeStateApi, account: AccountId, svc: LeaseService, holder: string, ttlMs: number,
  max: number): Promise<LeaseResult> {
  return stateCall(state, 'acquireLease', leaseKindFor(account, svc), holder, ttlMs, max);
}

export function releaseLeaseFor(state: BridgeStateApi, account: AccountId, svc: LeaseService, holder: string): Promise<void> {
  return stateCall(state, 'releaseLease', leaseKindFor(account, svc), holder);
}

/** One IMAP login against the per-minute login quota of `account`. */
export function consumeLoginFor(state: BridgeStateApi, account: AccountId, limit: number): Promise<QuotaResult> {
  return stateCall(state, 'consumeQuota', loginQuotaKeyFor(account), 1, limit, 'minute');
}

export function cacheGetFor(state: BridgeStateApi, account: AccountId, key: string): Promise<string | null> {
  return stateCall(state, 'cacheGet', cacheKeyFor(account, key));
}

export function cachePutFor(state: BridgeStateApi, account: AccountId, key: string, value: string, ttlSec: number): Promise<void> {
  return stateCall(state, 'cachePut', cacheKeyFor(account, key), value, ttlSec);
}

export function cacheDeleteFor(state: BridgeStateApi, account: AccountId, key: string): Promise<void> {
  return stateCall(state, 'cacheDelete', cacheKeyFor(account, key));
}

export function cardIndexGetFor(state: BridgeStateApi, account: AccountId, collection: string): Promise<CardIndexEntry[]> {
  return stateCall(state, 'cardIndex2Get', account, collection);
}

export function cardIndexApplyFor(state: BridgeStateApi, account: AccountId, collection: string, upserts: CardIndexEntry[],
  deleteHrefs: string[]): Promise<void> {
  return stateCall(state, 'cardIndex2Apply', account, collection, upserts, deleteHrefs);
}

// ---------------------------------------------------------------------------------------------------------------------
// Circuit policy (today's src/mail/session.ts requireCircuitClosed / noteAuth, per account)

export interface AccountStateContext {
  readonly state: BridgeStateApi;
  readonly log: Logger;
  /** The call's correlation id (log records only). */
  readonly cid: string;
  readonly account: AccountId;
}

/**
 * Fails closed unless the account's breaker is explicitly closed: open (or any answer but `open: false`) →
 * circuit_open; a DO failure → internal{state_unavailable}, except state_method_missing, which is rethrown unchanged.
 */
export async function requireCircuitClosed(c: AccountStateContext, upstream: CircuitUpstream, fingerprint: string): Promise<void> {
  let s: CircuitState;
  try {
    s = await checkCircuitFor(c.state, c.account, fingerprint);
  } catch (e) {
    c.log.error('circuit', { cid: c.cid, upstream, reason: isStateMethodMissing(e) ? 'state_method_missing' : 'check_failed', errName: errName(e) });
    throw stateFailure(e);
  }
  if (s === null || typeof s !== 'object' || s.open !== false) {
    c.log.warn('circuit', { cid: c.cid, upstream, reason: 'open' });
    throw new BridgeError('circuit_open');
  }
}

/**
 * The breaker signal. Advisory, as today: a DO failure is logged (`note_failed`) and does not change the call's
 * outcome — except state_method_missing, which is logged under its own reason and rethrown (never swallowed).
 */
export async function noteAuthOutcome(c: AccountStateContext, upstream: CircuitUpstream, outcome: 'ok' | 'failed', fingerprint: string): Promise<void> {
  try {
    const s = await noteAuthFor(c.state, c.account, outcome, fingerprint);
    if (outcome === 'failed') c.log.warn('circuit', { cid: c.cid, upstream, reason: s?.open === true ? 'opened' : 'auth_failed' });
  } catch (e) {
    if (isStateMethodMissing(e)) {
      c.log.error('circuit', { cid: c.cid, upstream, reason: 'state_method_missing', errName: errName(e) });
      throw e;
    }
    c.log.warn('circuit', { cid: c.cid, upstream, reason: 'note_failed', errName: errName(e) });
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// The DAV client's circuit port (plan §4(d)): the protocol module stops calling the DO for circuits.

export interface DavCircuitPort {
  /** Before the client's first request: the fingerprint once the breaker is closed; open → circuit_open. */
  check(): Promise<string>;
  /** After a 2xx (once per client) or a 401. Advisory, except state_method_missing. */
  note(outcome: 'ok' | 'failed', fingerprint: string): Promise<void>;
}

/**
 * Today's DavClient semantics per account: any failure of the fingerprint or the check is `internal` (no reason, as
 * today), except state_method_missing (rethrown unchanged); an open breaker is circuit_open. `note` swallows every
 * failure as today's `.catch(() => undefined)` does, except state_method_missing.
 */
export function davCircuitPort(state: BridgeStateApi, account: AccountId, fingerprint: () => Promise<string>): DavCircuitPort {
  return Object.freeze({
    async check(): Promise<string> {
      let fp: string;
      let open: boolean;
      try {
        fp = await fingerprint();
        open = (await checkCircuitFor(state, account, fp)).open;
      } catch (e) {
        if (isStateMethodMissing(e)) throw e;
        // S5a: the fingerprint of an account whose stored password cannot be opened is refused as `disabled`, said as that.
        if (e instanceof BridgeError && e.code === 'disabled') throw e;
        throw new BridgeError('internal');
      }
      if (open) throw new BridgeError('circuit_open');
      return fp;
    },
    async note(outcome: 'ok' | 'failed', fp: string): Promise<void> {
      try {
        await noteAuthFor(state, account, outcome, fp);
      } catch (e) {
        if (isStateMethodMissing(e)) throw e;
      }
    },
  });
}
