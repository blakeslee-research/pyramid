// The policy resolver (GATEWAY-DESIGN §8.1-§8.3, decisions 9, 22, 23, 29; SEC-83). Pure: imports only types from
// src/config/schema plus ./address (source-scan rule). No I/O, no clock, no work at module load beyond constants.
//
// A binding's effective policy is the meet ("most restrictive wins") of four kinds of level, folded in this order:
// global, the legacy safety layer (declared mode only), each effective tag of the binding (sorted, de-duplicated), the
// account. There is no binding-level policy: a binding only replaces the account's tags (decision 23).
//   readOnly, draftOnly   logical OR
//   outbound allowlist    intersection; a level without a list adds no constraint; the global level without a list
//                         means NOBODY (decision 22), so the result is never "everyone"; an invalid list anywhere marks
//                         the result invalid (the effective list is then empty)
//   daily caps            kept per (scope, action), scope global / tag:<name> / account:<id>; the same scope and action
//                         twice keeps the minimum; legacy caps belong to the global scope
// Every level is re-checked here (`sanitizeLevel`) even though the loader already parsed it: anything malformed fails
// closed. The result is plain frozen data.
import { normalizeAddress } from './address';
import type { AccountId, CategoryId, GatewayConfig, GatewayPolicy, LegacyLayer, QuotaAction, Tag } from '../config/schema';

/**
 * Every quota action in resolver order, and each action's largest daily cap. Copies of src/config/schema.ts
 * QUOTA_ACTIONS and QUOTA_MAX_DAILY (this module imports only types from there); policy.test.ts pins them equal.
 */
export const POLICY_QUOTA_ACTIONS = ['send', 'drafts', 'mail-updates', 'mail-trash', 'calendar-writes', 'contact-writes', 'deletes'] as const satisfies readonly QuotaAction[];
export const POLICY_MAX_DAILY: Readonly<Record<QuotaAction, number>> = Object.freeze({
  send: 500, drafts: 1000, 'mail-updates': 5000, 'mail-trash': 500, 'calendar-writes': 1000, 'contact-writes': 1000, deletes: 100,
} satisfies Record<QuotaAction, number>);

export type CapScope = 'global' | `tag:${Tag}` | `account:${AccountId}`;
export interface PolicyCap { readonly scope: CapScope; readonly action: QuotaAction; readonly limit: number }

/** One level placed in its cap scope: the operand of `meetLevels`. `allowlist` null = this level sets no list. */
export interface ScopedLevel {
  readonly readOnly: boolean;
  readonly draftOnly: boolean;
  readonly allowlist: readonly string[] | null;
  readonly invalid: boolean;
  readonly caps: readonly PolicyCap[];
}

export interface EffectivePolicy {
  readonly readOnly: boolean;
  readonly draftOnly: boolean;
  /** The effective outbound allowlist: empty when invalid or draft-only. */
  readonly allowlist: { readonly set: ReadonlySet<string>; readonly invalid: boolean };
  /** Sorted by scope (global, tags by name, account) then by quota-action order. */
  readonly caps: readonly PolicyCap[];
}

const LEVEL_KEYS: ReadonlySet<string> = new Set(['readOnly', 'draftOnly', 'outboundAllowlist', 'outboundAllowlistInvalid', 'dailyCaps']);
const TAG_RE = /^[a-z][a-z0-9-]{0,23}$/;
const ACCOUNT_RE = /^[a-z][a-z0-9-]{1,30}$/;

const EMPTY_LEVEL: GatewayPolicy = Object.freeze({
  readOnly: false, draftOnly: false, outboundAllowlist: null, outboundAllowlistInvalid: false, dailyCaps: Object.freeze({}),
});
const READ_ONLY_LEVEL: GatewayPolicy = Object.freeze({ ...EMPTY_LEVEL, readOnly: true });

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

function isQuotaAction(a: string): a is QuotaAction {
  return (POLICY_QUOTA_ACTIONS as readonly string[]).includes(a);
}

/**
 * A defensive re-check of an already-parsed level (GatewayPolicy). Not a plain object, an unknown key or a non-boolean
 * flag → read-only; a list that is not an array of normalized addresses → empty and invalid; a cap that is not an
 * integer from 0 to that action's maximum → 0; an unknown quota action → dropped and read-only.
 */
export function sanitizeLevel(x: unknown): GatewayPolicy {
  if (!isPlainObject(x)) return READ_ONLY_LEVEL;
  let readOnly = false;
  let forceReadOnly = false;
  for (const k of Object.keys(x)) if (!LEVEL_KEYS.has(k)) forceReadOnly = true;
  const flag = (v: unknown): boolean => {
    if (typeof v === 'boolean') return v;
    forceReadOnly = true;
    return true;
  };
  readOnly = flag(x.readOnly);
  const draftOnly = flag(x.draftOnly);
  let listInvalid = flag(x.outboundAllowlistInvalid);
  let list: string[] | null = null;
  const rawList = x.outboundAllowlist;
  if (rawList !== null) {
    if (Array.isArray(rawList) && Array.from(rawList as unknown[]).every((a) => typeof a === 'string' && normalizeAddress(a) === a)) {
      list = [...new Set(rawList as string[])];
    } else {
      list = [];
      listInvalid = true;
    }
  }
  if (listInvalid) list = [];
  const caps: Partial<Record<QuotaAction, number>> = {};
  const rawCaps = x.dailyCaps;
  if (!isPlainObject(rawCaps)) {
    forceReadOnly = true;
  } else {
    for (const [a, n] of Object.entries(rawCaps)) {
      if (!isQuotaAction(a)) { forceReadOnly = true; continue; }
      caps[a] = typeof n === 'number' && Number.isInteger(n) && n >= 0 && n <= POLICY_MAX_DAILY[a] ? n : 0;
    }
  }
  return Object.freeze({
    readOnly: readOnly || forceReadOnly, draftOnly, outboundAllowlist: list === null ? null : Object.freeze(list),
    outboundAllowlistInvalid: listInvalid, dailyCaps: Object.freeze(caps),
  });
}

function scopeRank(s: CapScope): number {
  return s === 'global' ? 0 : s.startsWith('tag:') ? 1 : 2;
}

function compareCaps(a: PolicyCap, b: PolicyCap): number {
  const r = scopeRank(a.scope) - scopeRank(b.scope);
  if (r !== 0) return r;
  if (a.scope !== b.scope) return a.scope < b.scope ? -1 : 1;
  return POLICY_QUOTA_ACTIONS.indexOf(a.action) - POLICY_QUOTA_ACTIONS.indexOf(b.action);
}

/** Caps with the minimum kept per (scope, action), sorted. */
function mergeCaps(...lists: readonly (readonly PolicyCap[])[]): PolicyCap[] {
  const byKey = new Map<string, PolicyCap>();
  for (const list of lists) {
    for (const c of list) {
      const k = `${c.scope} ${c.action}`;
      const prev = byKey.get(k);
      if (prev === undefined || c.limit < prev.limit) byKey.set(k, Object.freeze({ scope: c.scope, action: c.action, limit: c.limit }));
    }
  }
  return [...byKey.values()].sort(compareCaps);
}

/** A sanitized level placed in `scope` (its caps get that scope). */
export function scopeLevel(level: GatewayPolicy, scope: CapScope): ScopedLevel {
  const caps: PolicyCap[] = [];
  for (const a of POLICY_QUOTA_ACTIONS) {
    const n = level.dailyCaps[a];
    if (n !== undefined) caps.push({ scope, action: a, limit: n });
  }
  return Object.freeze({
    readOnly: level.readOnly, draftOnly: level.draftOnly,
    allowlist: level.outboundAllowlist === null ? null : Object.freeze([...level.outboundAllowlist].sort()),
    invalid: level.outboundAllowlistInvalid, caps: Object.freeze(mergeCaps(caps)),
  });
}

/** The meet of two scoped levels: commutative, associative and idempotent on this canonical form. */
export function meetLevels(a: ScopedLevel, b: ScopedLevel): ScopedLevel {
  let allowlist: readonly string[] | null;
  if (a.allowlist === null) allowlist = b.allowlist;
  else if (b.allowlist === null) allowlist = a.allowlist;
  else {
    const other = new Set(b.allowlist);
    allowlist = a.allowlist.filter((x) => other.has(x));
  }
  return Object.freeze({
    readOnly: a.readOnly || b.readOnly,
    draftOnly: a.draftOnly || b.draftOnly,
    allowlist: allowlist === null ? null : Object.freeze([...new Set(allowlist)].sort()),
    invalid: a.invalid || b.invalid,
    caps: Object.freeze(mergeCaps(a.caps, b.caps)),
  });
}

/**
 * The effective policy of one binding (§8.2): global, then the legacy layer (null when none), then each tag (sorted,
 * de-duplicated; a null policy adds nothing), then the account. Fails closed on malformed input.
 */
export function resolvePolicy(global: GatewayPolicy, legacy: GatewayPolicy | null,
  tags: readonly { readonly tag: Tag; readonly policy: GatewayPolicy | null }[],
  account: { readonly id: AccountId; readonly policy: GatewayPolicy }): EffectivePolicy {
  const g = scopeLevel(sanitizeLevel(global), 'global');
  // An undeclared global list means nobody (decision 22): the result is never "everyone".
  let acc: ScopedLevel = g.allowlist === null ? { ...g, allowlist: [] } : g;
  if (legacy !== null) acc = meetLevels(acc, scopeLevel(sanitizeLevel(legacy), 'global'));
  if (!Array.isArray(tags)) {
    acc = meetLevels(acc, scopeLevel(READ_ONLY_LEVEL, 'global'));
  } else {
    const byTag = new Map<string, GatewayPolicy | null>();
    let bad = false;
    for (const t of tags as readonly unknown[]) {
      const tag = isPlainObject(t) ? t.tag : undefined;
      if (typeof tag !== 'string' || !TAG_RE.test(tag)) { bad = true; continue; }
      const p = (t as { policy: unknown }).policy;
      // A tag listed twice keeps both levels (their meet): never the looser one.
      const level = p === null ? null : sanitizeLevel(p);
      const prev = byTag.get(tag);
      if (prev === undefined) byTag.set(tag, level);
      else if (prev === null) byTag.set(tag, level);
      else if (level !== null) {
        const m = meetLevels(scopeLevel(prev, `tag:${tag}`), scopeLevel(level, `tag:${tag}`));
        byTag.set(tag, levelOf(m, `tag:${tag}`));
      }
    }
    if (bad) acc = meetLevels(acc, scopeLevel(READ_ONLY_LEVEL, 'global'));
    for (const tag of [...byTag.keys()].sort()) {
      const level = byTag.get(tag);
      if (level !== null && level !== undefined) acc = meetLevels(acc, scopeLevel(level, `tag:${tag}`));
    }
  }
  const id = isPlainObject(account) ? account.id : undefined;
  if (typeof id !== 'string' || !ACCOUNT_RE.test(id)) acc = meetLevels(acc, scopeLevel(READ_ONLY_LEVEL, 'global'));
  else acc = meetLevels(acc, scopeLevel(sanitizeLevel((account as { policy: unknown }).policy), `account:${id}`));
  return finalize(acc);
}

/** A scoped level turned back into a level of one scope (the caps of that scope only). */
function levelOf(s: ScopedLevel, scope: CapScope): GatewayPolicy {
  const caps: Partial<Record<QuotaAction, number>> = {};
  for (const c of s.caps) if (c.scope === scope) caps[c.action] = c.limit;
  return Object.freeze({ readOnly: s.readOnly, draftOnly: s.draftOnly, outboundAllowlist: s.allowlist,
    outboundAllowlistInvalid: s.invalid, dailyCaps: Object.freeze(caps) });
}

function finalize(s: ScopedLevel): EffectivePolicy {
  const open = !s.invalid && !s.draftOnly;
  const set: ReadonlySet<string> = new Set(open ? (s.allowlist ?? []) : []);
  return Object.freeze({
    readOnly: s.readOnly, draftOnly: s.draftOnly,
    allowlist: Object.freeze({ set: Object.freeze(set), invalid: s.invalid }),
    caps: Object.freeze([...s.caps].sort(compareCaps)),
  });
}

/**
 * The legacy safety layer as a policy level (§7.6): only its allowlist and its caps. Its operation switches are applied
 * in a later phase.
 */
export function legacyPolicyOf(layer: LegacyLayer): GatewayPolicy {
  const l = layer.outboundAllowlist;
  return Object.freeze({
    readOnly: false, draftOnly: false,
    outboundAllowlist: l === null ? null : Object.freeze(l.invalid ? [] : [...l.addresses]),
    outboundAllowlistInvalid: l !== null && l.invalid,
    dailyCaps: Object.freeze({ ...layer.dailyCaps }),
  });
}

/**
 * The effective policy of `accountId`'s binding for `category`, or null when the model is invalid or the account or
 * binding is missing. A tag missing from the declared vocabulary counts as read-only.
 */
export function policyForBinding(model: GatewayConfig, accountId: AccountId, category: CategoryId): EffectivePolicy | null {
  if (model.mode !== 'synthesized' && model.mode !== 'declared') return null;
  const account = model.accounts.find((a) => a.id === accountId);
  if (account === undefined || !Object.hasOwn(account.services, category)) return null;
  const binding = account.services[category];
  if (binding === undefined) return null;
  const tags = binding.tags.map((tag) => ({
    tag, policy: Object.hasOwn(model.tags, tag) ? (model.tags[tag]?.policy ?? null) : READ_ONLY_LEVEL,
  }));
  const legacy = model.legacy === null ? null : legacyPolicyOf(model.legacy);
  return resolvePolicy(model.global.policy, legacy, tags, { id: account.id, policy: account.policy });
}

/** The tightest daily cap on `action` over every scope, or null when no scope caps it. */
export function capFor(policy: EffectivePolicy, action: QuotaAction): number | null {
  let min: number | null = null;
  for (const c of policy.caps) if (c.action === action && (min === null || c.limit < min)) min = c.limit;
  return min;
}
