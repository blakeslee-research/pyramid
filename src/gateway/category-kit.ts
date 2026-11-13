// The category kit (GATEWAY-CONTRACTS C§11 "core helpers … category-kit re-exports them for category code"; D4c-mail plan
// §1.2, §1.4). CATEGORY code only: a connector may not import this module (rule C1 lists only gateway/kit and the
// contract), which matters because `untrusted` is here. SEC-111: only categories build UntrustedText; a connector returns
// raw material and never wraps or vouches for it (rule C12 bans the constructor and the type in connector files).
//
// D4c-mail-1 "realm" ships these with no caller on the live path: defineCategory (the mail module uses it in D4c-mail-2),
// `untrusted` (re-exported unchanged from src/core/content), and accountArg (the audit and backup plumbing of SEC-96).
// Pure functions only: no I/O, no state, nothing evaluated at module load. No error raised here carries a value it was
// given.
import type { AccountId, CategoryModule } from './contract';
import { BridgeError } from '../core/errors';
import { freeze, hasOwn, isArray, isView, ownDescriptor, ownNames, protoOf, regExpTest } from '../core/intrinsics';

export { untrusted } from '../core/content';
export type { UntrustedText } from '../core/content';

/**
 * Types a category module (C§2.1) and returns it frozen: the module and every plain object, array and function in it,
 * all the way down, EXCEPT the schemas it holds (any object with a `safeParse` function is left as it is: a schema caches
 * state on itself) and the `conformance` suite (test material, built into a mutable world by the test kit). Own data
 * properties only are followed, so no getter of the module runs. Never throws (the registry test validates the rest).
 */
export function defineCategory<C extends string, Conn, Cap extends string>(m: CategoryModule<C, Conn, Cap>): CategoryModule<C, Conn, Cap> {
  freezeTree(m, 0, true);
  return m;
}

const MAX_FREEZE_DEPTH = 32;

function freezeTree(v: unknown, depth: number, isModule: boolean): void {
  if ((typeof v !== 'object' && typeof v !== 'function') || v === null || depth > MAX_FREEZE_DEPTH) return;
  // A typed array cannot be frozen (TypeError); a module never holds one, but this must not throw.
  if (isView(v) || isSchema(v)) return;
  freeze(v);
  if (typeof v === 'function') return;
  const names = ownNames(v);
  for (let i = 0; i < names.length; i++) {
    const k = names[i] as string;
    if (isModule && k === 'conformance') continue;
    if (isArray(v) && k === 'length') continue;
    const d = ownDescriptor(v, k);
    if (d !== undefined && hasOwn(d, 'value')) freezeTree(d.value, depth + 1, false);
  }
}

/** An object carrying an own or inherited `safeParse` (a function, or an accessor: zod 4 defines it lazily on the
 *  prototype): a schema. Decided from descriptors only, so no getter runs. */
function isSchema(v: object): boolean {
  let o: object | null = v;
  for (let hops = 0; hops < 16 && o !== null; hops++) {
    const d = ownDescriptor(o, 'safeParse');
    if (d !== undefined) return hasOwn(d, 'value') ? typeof d.value === 'function' : typeof d.get === 'function';
    o = protoOf(o) as object | null;
  }
  return false;
}

// ---------------------------------------------------------------------------------------------------------------------
// The account argument of the audit and backup plumbing (SEC-96; plan §3.2): today's stored rows must stay
// byte-identical, so the legacy `icloud` account (and no account) passes NOTHING, and any other account passes its id.

/** The legacy account: its rows store NULL for the account (the DO's recordAudit/putBackup contract, D3). */
const LEGACY_ACCOUNT = 'icloud';
/** The account-id rule (C§1; src/config/schema.ts AccountIdZ), private so no importer can alter it. */
const ACCOUNT_ID = /^[a-z][a-z0-9-]{1,30}$/;

/** What accountArg yields for the legacy account or no account: no property at all. */
const NO_ACCOUNT: { readonly account?: AccountId } = freeze({});

/**
 * `{}` for no account (null or undefined) and for `icloud`; `{ account: id }` for any other valid account id, to be
 * spread into an audit or backup entry. A value that is not a valid account id → internal (no detail; the value is never
 * echoed): no caller can produce one from a validated config, and storing it would be worse than failing.
 */
export function accountArg(id: AccountId | null | undefined): { readonly account?: AccountId } {
  if (id === null || id === undefined || id === LEGACY_ACCOUNT) return NO_ACCOUNT;
  if (typeof id !== 'string' || !regExpTest(ACCOUNT_ID, id)) throw new BridgeError('internal');
  return freeze({ account: id });
}
