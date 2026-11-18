// D6b selectors and id fields → targets (GATEWAY-DESIGN §9.2, §9.4, §9.8; plan §2, §3 "Stage 2 modules"; SEC-80, SEC-81,
// SEC-97). PURE: no clock, no storage, no network, no logging. The wrapper (src/gateway/tools.ts) calls resolveCall after
// the schema and BEFORE idempotency, quota, lease or egress, so every refusal here happens before any effect (SEC-80).
//
// TARGETS.
//  - fan-out: the visible bindings of the spec's category with the spec's op enabled, ∩ `accounts` (when given) ∩ the
//    bindings whose effective tags include ANY of `tags` (when given) ∩ the accounts the input's ids name (when any);
//    nothing left → invalid_input{reason:'no_matching_accounts'}; more than `fanoutMax` →
//    invalid_input{reason:'too_many_targets', hint:'narrow with accounts or tags'} (nothing is silently dropped).
//  - byId: the account the id names (every id field of the call must name the same account).
//  - account (writes, W1-W3): `account` is required (invalid_input{field:'account'}); the account's binding of the category
//    must be visible (else unknown_account) with the op enabled after policy (else disabled{read_only|op_disabled}); every
//    id must name that account (W2, else cross_account_reference).
// UNKNOWN = INVISIBLE (SEC-81). An account no visible binding names gets invalid_input{field, reason:'unknown_account'},
// whether it does not exist or the grant cannot see it: the answer is built from the field name and constants only.
//
// IDS. Every declared id field (spec.idFields; a path such as 'ids[]' or 'replyToId', '[]' stepping into every element)
// holding a string is translated:
//  - a first-format id or cursor → stale_id{field, reason:'legacy_format', hint:'Search again for current ids.'} (the
//    wrapper's pre-scan answers this first; here it is defence in depth);
//  - a field WITHOUT `accepts`: a second-format id of the field's kind → its first-format (legacy) string (m1./mo1./mg1.,
//    k1./e1./c1., an iCloud folder → its mailbox name, a linked folder → its container local); anything else →
//    invalid_input{field};
//  - a field WITH `accepts` (a CONTAINER field: mail `folder`/`moveTo`, a calendar given as a container) → a ContainerRef
//    object: an id (when 'id' is accepted) → `{local}` = the listing `local` its payload carries; a mail role word (when
//    'role' is accepted) → `{role}`; any other string (when 'name' is accepted) → `{name}`, which needs exactly one
//    target (else invalid_input{field, reason:'too_many_targets', hint}); else invalid_input{field}. The category entry
//    resolves the ref with resolveContainerRef against a listing taken inside its own session (fresh for writes) and
//    applies the protected-role rules to the RESOLVED entry (SEC-97): a forged id never reaches a connector unlisted.
// The error `field` is the path without '[]' (e.g. 'ids'). Which first format a mail id of an account decodes to (`m1.`,
// `mo1.`, `mg1.`) is the KIND of that account's mail binding (Run 2 S2: accountKindOf over `bindings`), never its name.
//
// THE INPUT RETURNED. A copy (the argument is never changed): `accounts`, `tags` and `account` removed; the id fields
// translated as above; `cursor` and every other field unchanged (the wrapper consumes `cursor` itself). `perTarget`
// gives each target's input: the same, with array id fields narrowed to that account's ids (a fan-out source's input).
import { BridgeError } from '../core/errors';
import { freeze, hasOwn, isArray } from '../core/intrinsics';
import { accountKindOf, opEnabled, type VisibleBinding } from './accounts';
import type { AccountId } from './contract';
import { decodeGlobalIdOf, decodeGlobalIdParts, globalIdAccount, isLegacyFormat, type AccountKindOf, type GlobalIdKind } from './ids';
import type { AnyToolSpec, IdField } from './tools';

/** A container reference as the entries resolve it (resolveContainerRef): an id's connector local, a role, or an exact name. */
export type ContainerRef = { readonly local: string } | { readonly role: string } | { readonly name: string };

export interface Resolved {
  /** The bindings the call runs on, in `bindings` order (exactly one for byId and account tools). */
  readonly targets: readonly VisibleBinding[];
  /** The input as described in the module header (ids legacy, containers as ContainerRef, selectors removed, cursor kept). */
  readonly input: Record<string, unknown>;
  /** ADDITION: per target account, `input` with array id fields narrowed to that account's ids (fan-out sources). */
  readonly perTarget: Readonly<Record<AccountId, Record<string, unknown>>>;
}

/** The mail role words a container field accepts as a role (src/core/config.ts MAILBOX_ROLES). */
const ROLE_WORDS: readonly string[] = freeze(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive']);
const STALE_HINT = 'Search again for current ids.';
const NARROW_HINT = 'narrow with accounts or tags';
const CROSS_HINT = 'Use ids of the account named in account (each account\'s ids come from its own results).';

const invalid = (detail: { field?: string; reason?: string; hint?: string }): BridgeError => new BridgeError('invalid_input', detail);
const unknownAccount = (field: string): BridgeError => invalid({ field, reason: 'unknown_account' });

/** The error field of a declared path: the path without '[]'. */
function fieldOf(path: string): string {
  return path.split('[]').join('');
}

/** One decoded leaf: the account it names (null = none: a role or a name) and its replacement. */
interface Leaf { readonly account: AccountId | null; readonly out: unknown; readonly name: boolean }

/** Decodes one string of field `f` (see the module header). Throws the field's BridgeError. */
function decodeLeaf(f: IdField, v: string, visible: ReadonlySet<AccountId>, kindOf: AccountKindOf): Leaf {
  const field = fieldOf(f.path);
  if (isLegacyFormat(v)) throw new BridgeError('stale_id', { field, reason: 'legacy_format', hint: STALE_HINT });
  const kind = f.kind as GlobalIdKind;
  const accepts = f.accepts;
  const acct = globalIdAccount(v);
  if (accepts === undefined || (acct !== null && accepts.includes('id'))) {
    if (acct === null) throw invalid({ field });
    if (!visible.has(acct)) throw unknownAccount(field);
    if (accepts === undefined) {
      const d = decodeGlobalIdOf(kind, v, kindOf);
      if (d === null) throw invalid({ field });
      return { account: d.account, out: d.legacy, name: false };
    }
    const p = decodeGlobalIdParts(kind, v, kindOf);
    if (p === null) throw invalid({ field });
    return { account: p.account, out: freeze({ local: p.local }), name: false };
  }
  // A role word in any case (today's resolveFolder: `input.toLowerCase()` against the roles).
  if (accepts.includes('role') && kind === 'folder' && ROLE_WORDS.includes(v.toLowerCase())) {
    return { account: null, out: freeze({ role: v.toLowerCase() }), name: false };
  }
  if (accepts.includes('name')) return { account: null, out: freeze({ name: v }), name: true };
  throw invalid({ field });
}

/**
 * A copy of `value` with every string at `segs` replaced by `fn`'s answer; an array element whose answer is `drop` is
 * removed. Objects and arrays along the path are copied; nothing else is touched.
 */
const DROP: unique symbol = Symbol('drop');
function mapPath(value: unknown, segs: readonly string[], fn: (v: string) => unknown): unknown {
  if (segs.length === 0) return typeof value === 'string' ? fn(value) : value;
  const [head, ...rest] = segs as [string, ...string[]];
  const each = head.endsWith('[]');
  const key = each ? head.slice(0, -2) : head;
  if (value === null || typeof value !== 'object' || isArray(value) || !hasOwn(value, key)) return value;
  const obj = value as Record<string, unknown>;
  const inner = obj[key];
  let next: unknown;
  if (each) {
    if (!isArray(inner)) return value;
    const arr: unknown[] = [];
    for (const el of inner) {
      const m = mapPath(el, rest, fn);
      if (m !== DROP) arr.push(m);
    }
    next = arr;
  } else {
    next = mapPath(inner, rest, fn);
    if (next === DROP) next = inner;
  }
  return { ...obj, [key]: next };
}

function segsOf(path: string): readonly string[] {
  return path.split('.');
}

function stringList(v: unknown): readonly string[] | null {
  if (v === undefined) return null;
  return isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

/**
 * Pure. `bindings` = EVERY binding the grant sees, all categories (visibleBindings(deps, grant)); an account none of them
 * names is unknown. `input` is the schema-checked input with the selectors. Throws BridgeError (plan §2):
 * invalid_input{field:'accounts'|'account'|<id field>, reason:'unknown_account'} (identical for unknown and invisible),
 * invalid_input{reason:'no_matching_accounts'}, invalid_input{reason:'too_many_targets', hint}, invalid_input{field:'account'}
 * (a write without it), invalid_input{field, reason:'cross_account_reference', hint}, invalid_input{field} (a malformed id),
 * stale_id{field, reason:'legacy_format', hint}, disabled{reason:'read_only'|'op_disabled'}. See the module header for
 * what the returned input holds (ids legacy, container fields as ContainerRef, `cursor` kept, selectors removed).
 */
export function resolveCall(spec: AnyToolSpec, input: Record<string, unknown>, bindings: readonly VisibleBinding[], fanoutMax: number): Resolved {
  const visible = new Set<AccountId>(bindings.map((b) => b.account));
  const kindOf = accountKindOf(bindings);
  const inCategory = bindings.filter((b) => b.category === spec.category);
  const src: Record<string, unknown> = input !== null && typeof input === 'object' ? input : {};

  // W1 and the selectors' own accounts, before anything is decoded.
  let writeAccount: AccountId | null = null;
  if (spec.targeting === 'account') {
    const a = src.account;
    if (typeof a !== 'string') throw invalid({ field: 'account' });
    if (!visible.has(a)) throw unknownAccount('account');
    writeAccount = a;
  }
  const accounts = spec.targeting === 'fanout' ? stringList(src.accounts) : null;
  if (accounts !== null) for (const a of accounts) if (!visible.has(a)) throw unknownAccount('accounts');
  const tags = spec.targeting === 'fanout' ? stringList(src.tags) : null;

  // The id fields, decoded once (every refusal of a malformed, legacy or unknown-account id happens here).
  const implied: { readonly field: string; readonly account: AccountId }[] = [];
  const seen: { nameField: string | null } = { nameField: null };
  let out: Record<string, unknown> = { ...src };
  delete out.accounts;
  delete out.tags;
  delete out.account;
  for (const f of spec.idFields) {
    out = mapPath(out, segsOf(f.path), (v) => {
      const leaf = decodeLeaf(f, v, visible, kindOf);
      if (leaf.account !== null) implied.push({ field: fieldOf(f.path), account: leaf.account });
      if (leaf.name && seen.nameField === null) seen.nameField = fieldOf(f.path);
      return leaf.out;
    }) as Record<string, unknown>;
  }

  let targets: VisibleBinding[];
  if (spec.targeting === 'fanout') {
    const impliedSet = new Set(implied.map((i) => i.account));
    targets = inCategory.filter((b) => opEnabled(b, spec.op)
      && (accounts === null || accounts.includes(b.account))
      && (tags === null || b.tags.some((t) => tags.includes(t)))
      && (impliedSet.size === 0 || impliedSet.has(b.account)));
    if (targets.length === 0) {
      // Every NAMED account has a binding of the category with the op off: the answer a by-id call to it gives (W3).
      const named = accounts === null ? [] : accounts.map((a) => inCategory.find((b) => b.account === a));
      if (named.length > 0 && named.every((b) => b !== undefined && !opEnabled(b, spec.op))) {
        throw new BridgeError('disabled', { reason: spec.op !== 'read' && named.every((b) => b!.readOnly) ? 'read_only' : 'op_disabled' });
      }
      throw invalid({ reason: 'no_matching_accounts' });
    }
    if (targets.length > fanoutMax) throw invalid({ reason: 'too_many_targets', hint: NARROW_HINT });
  } else {
    let account: AccountId;
    let field: string;
    if (writeAccount !== null) {
      account = writeAccount;
      field = 'account';
      for (const i of implied) {
        if (i.account !== account) throw invalid({ field: i.field, reason: 'cross_account_reference', hint: CROSS_HINT });
      }
    } else {
      const first = implied[0];
      const firstField = spec.idFields[0];
      if (first === undefined) throw invalid({ field: firstField !== undefined ? fieldOf(firstField.path) : 'id' });
      account = first.account;
      field = first.field;
      for (const i of implied) {
        if (i.account !== account) throw invalid({ field: i.field, reason: 'cross_account_reference', hint: CROSS_HINT });
      }
    }
    const b = inCategory.find((x) => x.account === account);
    if (b === undefined) throw unknownAccount(field);
    if (!opEnabled(b, spec.op)) {
      throw new BridgeError('disabled', { reason: spec.op !== 'read' && b.readOnly ? 'read_only' : 'op_disabled' });
    }
    targets = [b];
  }
  if (seen.nameField !== null && targets.length > 1) throw invalid({ field: seen.nameField, reason: 'too_many_targets', hint: NARROW_HINT });

  // Per target: the same translation, keeping only ids of that account in arrays (a scalar of another account cannot
  // remain: the targets are within the accounts the ids name).
  const perTarget: Record<AccountId, Record<string, unknown>> = {};
  for (const t of targets) {
    let mine: Record<string, unknown> = { ...src };
    delete mine.accounts;
    delete mine.tags;
    delete mine.account;
    for (const f of spec.idFields) {
      mine = mapPath(mine, segsOf(f.path), (v) => {
        const leaf = decodeLeaf(f, v, visible, kindOf);
        return leaf.account !== null && leaf.account !== t.account ? DROP : leaf.out;
      }) as Record<string, unknown>;
    }
    perTarget[t.account] = mine;
  }
  return freeze({ targets: freeze(targets), input: out, perTarget: freeze(perTarget) });
}

/**
 * Pure: the entry of `listing` (taken in this call; fresh for writes) that `ref` names: `{local}` the entry with exactly
 * that local, `{role}` the first entry with that role, `{name}` the first entry whose `fullName` (else `name`) is exactly
 * it. Absent, or a ref of no single known shape → not_found{field}. The caller applies the protected-role rules to the
 * returned entry's role (SEC-97): a forged `f2.` id naming a protected container resolves to that container's real role.
 */
export function resolveContainerRef<E extends { readonly local: string; readonly role: string | null; readonly fullName?: string; readonly name?: string }>(
  listing: readonly E[], ref: ContainerRef, field: string): E {
  const notFound = (): never => { throw new BridgeError('not_found', { field }); };
  if (ref === null || typeof ref !== 'object' || !isArray(listing)) return notFound();
  const r = ref as Record<string, unknown>;
  const shapes = (hasOwn(r, 'local') ? 1 : 0) + (hasOwn(r, 'role') ? 1 : 0) + (hasOwn(r, 'name') ? 1 : 0);
  if (shapes !== 1) return notFound();
  let hit: E | undefined;
  if (hasOwn(r, 'local') && typeof r.local === 'string') {
    const local = r.local;
    hit = listing.find((e) => e.local === local);
  } else if (hasOwn(r, 'role') && typeof r.role === 'string') {
    const role = r.role;
    hit = listing.find((e) => e.role === role);
  } else if (hasOwn(r, 'name') && typeof r.name === 'string') {
    const name = r.name;
    hit = listing.find((e) => (typeof e.fullName === 'string' ? e.fullName : e.name) === name);
  }
  return hit === undefined ? notFound() : hit;
}
