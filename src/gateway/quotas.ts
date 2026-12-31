// D6b daily caps over one or several scopes (GATEWAY-DESIGN §8.2, §8.4; plan §3 "Stage 2 modules", §8 item 7). The first
// caller of the state's consumeQuotas (shipped in D2 with no caller).
//
// NO CAP, or ONE CAP ON THE ACCOUNT'S OWN SCOPE (`account:<account>`): exactly today's single-key call, statement by
// statement as the mail call context's quota/quotaAllows did it (src/gateway/call-context.ts), on the account's own storage
// key (storageKeyFor: the bare key `<action>` for `icloud`, `<action>@a:<account>` otherwise): no cap → the state's
// countQuota(key, n), best effort (a failure is only the warn line `quota` {cid, reason: key, decision: 'count_failed',
// errName}); a cap → the state's consumeQuota(key, n, cap, 'utc-day') (a failure: the error line `quota` {cid, reason: key,
// errName} and internal{state_unavailable}); refused → the warn line `quota` {cid, reason: key, count: used} and
// daily_cap_reached{...detail, limit}. The count and consume methods are called DIRECTLY on the state (as today), never
// through stateCall, so the error of a state without them is today's. Synthesized mode (the deployment's LIMIT_* values) is
// always this case, so the recorded golden holds.
// A SHARED CAP (S5a: any cap on another scope, `global` or `tag:<t>`, even when it is the only one) or two or more capped
// scopes: ONE consumeQuotas call, all or nothing: each capped scope's key (quotaKeyFor: `<action>@g`, `<action>@t:<tag>`,
// `<action>@a:<account>`, the bare key for `account:icloud`) with its limit, plus the account's own key counted (limit
// null) when the account scope is not among them. So one shared cap counts every account's calls on ONE counter, and each
// account's own counter still says what that account did. Any failure → the error line and internal{state_unavailable}
// (fail closed); refused → the warn line naming the refused key and daily_cap_reached{...detail, limit}.
import type { BridgeStateApi, QuotaItem, QuotaResult, QuotasResult } from '../core/state';
import { stateCall } from '../core/state';
import { BridgeError } from '../core/errors';
import { isArray, isSafeInteger } from '../core/intrinsics';
import type { LogFields, Logger } from '../core/log';
import { quotaKeyFor, storageKeyFor } from '../state/state-keys';
import type { AccountId, CallPolicyCap, QuotaActionName, QuotaRefusalDetail } from './contract';

/** The policy part chargeQuota reads (EffectivePolicy and CallPolicy both fit). */
export interface QuotaPolicy { readonly caps: readonly Pick<CallPolicyCap, 'scope' | 'action' | 'limit'>[] }

/** The call's log target (today's `quota` lines). Absent: no line is written.
 *  `surface` (the single-counter case only; a shared cap or several scopes always fail closed with internal{state_unavailable}) reproduces how each
 *  category surfaced a failed cap-checked consumeQuota before D6b:
 *  - absent (mail): the error line `quota` {cid, reason, errName} and internal{state_unavailable};
 *  - 'calendar': no line; a BridgeError passes unchanged, anything else is the bare internal error;
 *  - 'contacts': no line; whatever the state threw passes unchanged.
 *  With 'calendar' or 'contacts' the count_failed line's errName is `e instanceof Error ? constructor name : typeof e`,
 *  and a refusal reads `allowed`, `used` and `limit` as those calls did. */
export interface QuotaLog { readonly log: Logger; readonly cid: string; readonly surface?: 'calendar' | 'contacts' }

const ACTIONS: readonly QuotaActionName[] = ['send', 'drafts', 'mail-updates', 'mail-trash', 'calendar-writes', 'contact-writes', 'deletes'];

function errName(e: unknown, l?: QuotaLog): string {
  if (l?.surface !== undefined) return e instanceof Error ? e.constructor.name : typeof e;
  return e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
    ? (e as { constructor: { name: string } }).constructor.name : typeof e;
}

const stateUnavailable = (): BridgeError => new BridgeError('internal', { reason: 'state_unavailable' });

/** The `quota` lines, when the caller gave a log target. */
function warn(l: QuotaLog | undefined, f: Omit<LogFields, 'cid'>): void {
  if (l !== undefined) l.log.warn('quota', { cid: l.cid, ...f });
}
function error(l: QuotaLog | undefined, f: Omit<LogFields, 'cid'>): void {
  if (l !== undefined) l.log.error('quota', { cid: l.cid, ...f });
}

/** The capped scopes of `action`, each once with its smallest limit, in the policy's order. */
function cappedScopes(policy: QuotaPolicy, action: QuotaActionName): { readonly scope: CallPolicyCap['scope']; readonly limit: number }[] {
  const out: { scope: CallPolicyCap['scope']; limit: number }[] = [];
  const caps = policy !== null && typeof policy === 'object' && isArray(policy.caps) ? policy.caps : null;
  if (caps === null) throw new BridgeError('internal', { reason: 'policy_unavailable' });
  for (const c of caps) {
    if (c === null || typeof c !== 'object' || c.action !== action) continue;
    if (typeof c.limit !== 'number' || !isSafeInteger(c.limit) || c.limit < 0) throw new BridgeError('internal', { reason: 'policy_unavailable' });
    const seen = out.find((x) => x.scope === c.scope);
    if (seen === undefined) out.push({ scope: c.scope, limit: c.limit });
    else if (c.limit < seen.limit) seen.limit = c.limit;
  }
  return out;
}

function checkArgs(action: unknown, n: unknown): asserts action is QuotaActionName {
  if (typeof action !== 'string' || !(ACTIONS as readonly string[]).includes(action)) throw new BridgeError('internal');
  if (typeof n !== 'number' || !isSafeInteger(n) || n < 1) throw new BridgeError('internal');
}

/** The account's own storage key (bare for icloud); an invalid account id → internal. */
function ownKey(account: AccountId, action: QuotaActionName): string {
  try {
    return storageKeyFor(account, { quota: action });
  } catch {
    throw new BridgeError('internal');
  }
}

/** One charge: true = allowed (or counted), false = refused (nothing charged), with the limit refused at. */
async function charge(state: BridgeStateApi, policy: QuotaPolicy, account: AccountId, action: QuotaActionName, n: number,
  log: QuotaLog | undefined): Promise<{ readonly ok: true } | { readonly ok: false; readonly limit: number }> {
  checkArgs(action, n);
  const scopes = cappedScopes(policy, action);
  const key = ownKey(account, action);
  // The single counter only when nothing but the account's own scope caps the action (S5a: a lone shared cap used to be
  // charged on each account's own counter, so it allowed its limit once per account).
  const only = scopes[0];
  if (scopes.length === 0 || (scopes.length === 1 && only !== undefined && only.scope === `account:${account}`)) {
    if (only === undefined) {
      try {
        await state.countQuota(key as Parameters<BridgeStateApi['countQuota']>[0], n);
      } catch (e) {
        warn(log, { reason: key, decision: 'count_failed', errName: errName(e, log) });
      }
      return { ok: true };
    }
    let r: QuotaResult;
    try {
      r = await state.consumeQuota(key as Parameters<BridgeStateApi['consumeQuota']>[0], n, only.limit, 'utc-day');
    } catch (e) {
      if (log?.surface === 'contacts') throw e;
      if (log?.surface === 'calendar') throw e instanceof BridgeError ? e : new BridgeError('internal');
      error(log, { reason: key, errName: errName(e) });
      throw stateUnavailable();
    }
    if (log?.surface !== undefined) {
      // Today's calendar and contacts reading of the result: `allowed` truthy, `used` and `limit` as stored.
      if (r.allowed) return { ok: true };
      warn(log, { reason: key, count: r.used });
      return { ok: false, limit: r.limit };
    }
    if (r?.allowed === true) return { ok: true };
    warn(log, { reason: key, count: Number(r?.used) });
    return { ok: false, limit: typeof r?.limit === 'number' ? r.limit : only.limit };
  }
  const items: QuotaItem[] = [];
  for (const s of scopes) {
    let k: string;
    try {
      k = quotaKeyFor(s.scope, action);
    } catch {
      throw new BridgeError('internal', { reason: 'policy_unavailable' });
    }
    items.push({ key: k as QuotaItem['key'], amount: n, limit: s.limit });
  }
  if (!items.some((i) => i.key === key)) items.push({ key: key as QuotaItem['key'], amount: n, limit: null });
  let r: QuotasResult;
  try {
    r = await stateCall(state, 'consumeQuotas', items);
  } catch (e) {
    error(log, { reason: key, errName: errName(e) });
    throw stateUnavailable();
  }
  if (r?.allowed === true) return { ok: true };
  if (r === null || typeof r !== 'object' || typeof r.limit !== 'number') {
    error(log, { reason: key, errName: 'malformed' });
    throw stateUnavailable();
  }
  const refused = items[r.index];
  warn(log, { reason: refused === undefined ? key : refused.key, count: Number(r.used) });
  return { ok: false, limit: r.limit };
}

/**
 * Charges `n` units of `action` for `account` (see the module header): resolves when allowed (or counted), throws
 * daily_cap_reached{...detail, limit} when a cap refuses, internal{state_unavailable} when the state fails on a capped
 * charge, internal on malformed arguments or policy.
 */
export async function chargeQuota(state: BridgeStateApi, policy: QuotaPolicy, account: AccountId, action: QuotaActionName, n: number,
  detail: QuotaRefusalDetail = {}, log?: QuotaLog): Promise<void> {
  const r = await charge(state, policy, account, action, n, log);
  if (!r.ok) throw new BridgeError('daily_cap_reached', { ...detail, limit: r.limit });
}

/** As chargeQuota, but a refused cap answers false (nothing charged) instead of throwing (mail's quotaAllows). */
export async function quotaAllows(state: BridgeStateApi, policy: QuotaPolicy, account: AccountId, action: QuotaActionName, n: number,
  log?: QuotaLog): Promise<boolean> {
  return (await charge(state, policy, account, action, n, log)).ok;
}
