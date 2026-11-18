// The session accounts the gateway serves (GATEWAY-P4b plan §3 "Per-account sessions"; P4c plan §4 "Per-protocol
// usernames"). Today there is one: the live iCloud account `icloud`. Since P4c (D4c-0) its logins come from the account's
// mail BINDING in the typed config model, obtained for the SAME Config object the caller holds (getGatewayConfigFor):
//  - IMAP logs in as binding.username and SMTP as binding.smtpUsername (null = binding.username). On the live worker
//    the model is synthesized from that Config, whose mail binding carries cfg.mail.imapUser (IMAP_USERNAME, else
//    MAIL_ADDRESS) and cfg.mail.smtpUser (MAIL_ADDRESS): exactly the logins the mail code has always used;
//  - the secret is named, never read (the binding's secret name; the session asks the secrets broker at login);
//  - at most binding.settings.maxConnections IMAP leases; the mailbox overrides are binding.settings.mailboxOverrides.
// The address and the writability still come from the Config, as before. No secret value is ever held here.
import { getGatewayConfigFor } from '../config/load';
import type { GatewayBinding, GatewayConfig } from '../config/schema';
import type { Config, Family, MailboxRole } from '../core/config';
import type { Env } from '../core/env';
import type { AppDeps } from '../core/context';
import { freeze, hasOwn, isArray } from '../core/intrinsics';
import { policyForBinding, type EffectivePolicy } from '../core/policy';
import { stateCall, type LinkedProviderKey } from '../core/state';
import type { AccountId, CategoryName, OpClass, Tag } from './contract';

/** The secret names a session account may name (the broker's declared Apple secret). */
export type SessionSecretName = 'APPLE_APP_PASSWORD';

export interface SessionAccount {
  readonly id: AccountId;
  /** The mail address (envelope sender, self address); not a secret. */
  readonly address: string;
  /** The IMAP login name. */
  readonly imapUser: string;
  /** The SMTP AUTH name. */
  readonly smtpUser: string;
  /** The NAME of the secret the session reads at login, never its value. */
  readonly secret: SessionSecretName;
  /** At most this many concurrent IMAP sessions (leases) for this account. */
  readonly maxLeases: 1 | 2 | 3;
  /** Role → mailbox name overrides (folder resolution). */
  readonly overrides: Readonly<Partial<Record<MailboxRole, string>>>;
  /**
   * Whether a write session may ever be needed: a mail write or send family is effective (sends append the Sent copy,
   * and the send fallback saves a draft). The binding policy's read-only switch is checked separately by the session
   * (disabled{read_only}), as the services do today.
   */
  readonly writable: boolean;
}

type MailConfig = NonNullable<Config['mail']>;

/** IMAP leases when a declared binding sets no `maxConnections`: today's IMAP_MAX_CONNECTIONS default. */
const DEFAULT_MAX_LEASES = 2;

/**
 * The descriptor read from the icloud mail binding, or null (fail closed: the session answers a bare `disabled` before
 * any network or storage call) when the iCloud session cannot honour that binding: a connector other than
 * `icloud-mail` (the session is pinned to iCloud's hosts), a secret other than the Apple app password (the only one the
 * broker serves to sessions), no username, or settings outside the connector's schema.
 */
function bindingSessionAccount(cfg: Config, mail: MailConfig, b: GatewayBinding): SessionAccount | null {
  if (b.connector !== 'icloud-mail' || b.secret !== 'APPLE_APP_PASSWORD' || b.username === null) return null;
  const max = b.settings.maxConnections ?? DEFAULT_MAX_LEASES;
  if (max !== 1 && max !== 2 && max !== 3) return null;
  const overrides = b.settings.mailboxOverrides ?? {};
  if (typeof overrides !== 'object' || overrides === null) return null;
  const e = cfg.effective;
  return Object.freeze({
    id: 'icloud',
    address: mail.address,
    imapUser: b.username,
    smtpUser: b.smtpUsername ?? b.username,
    secret: 'APPLE_APP_PASSWORD',
    maxLeases: max,
    overrides: overrides as Readonly<Partial<Record<MailboxRole, string>>>,
    writable: e['mail.write'] === true || e['mail.send'] === true,
  });
}

/**
 * The `icloud` session account read from its mail binding, or null: mail not configured; no icloud mail binding in the
 * model (it threw, it is invalid, it has no icloud account, the account has no mail binding: in synthesis exactly when
 * the Apple password is missing); or a binding the iCloud session cannot serve (see above). Null fails closed: the
 * session answers a bare `disabled` before any network or storage call, as for mail-not-configured. There is no other
 * source of logins (the interim Config-derived fallback was removed in D4c-mail-1).
 *
 * The model is the one getGatewayConfigFor gives for `deps.cfg` (memoized per Config object, so no per-call validation).
 */
export function icloudSessionAccount(deps: { readonly env: Env; readonly cfg: Config }): SessionAccount | null {
  const cfg = deps.cfg;
  if (cfg.mail === null) return null;
  let binding: GatewayBinding | undefined;
  try {
    binding = getGatewayConfigFor(deps.env, cfg).accounts.find((a) => a.id === 'icloud')?.services.mail;
  } catch {
    // Only the test seam throws here; nothing from the error is kept or logged.
    binding = undefined;
  }
  return binding === undefined ? null : bindingSessionAccount(cfg, cfg.mail, binding);
}

// =====================================================================================================================
// D6b: the bindings a grant sees (GATEWAY-DESIGN §9.2, §9.3, §9.8 W3; plan §5). visibleBindings and opEnabled are pure
// over the config model and the legacy capability families; bindingStatus and accountsListView also read the Durable
// Object (status only, never a secret).
//
// GRANT VIEW. In D6b every grant is a v1 grant and sees everything (`{tags: '*'}`); D7a supplies narrower views. The
// functions take the grant all the same and are tested with synthetic grants (tag lists), so the filtering exists before
// anything narrows it. A binding is visible when the grant's tags are '*' or share at least one tag with the binding's
// effective tags. Nothing here tells an invisible binding from an absent one.
//
// OPS. `ops[op]` is the binding's configured op, AND the effective policy permits it (read-only turns write and send
// off; draft-only keeps send on: the send path saves a draft), AND the legacy capability family of (connector, op) is
// effective (fail-closed AND until P8; a (connector, op) with no family is off). A binding whose policy cannot be
// resolved has every op off.

/** What a grant may see: '*' = every binding (every v1 grant in D6b), else the bindings sharing a tag with the list. */
export interface GrantView { readonly tags: '*' | readonly Tag[] }

/** One binding a grant sees, with its ops after policy and the legacy family. */
export interface VisibleBinding {
  readonly account: AccountId;
  /** The account's label (owner config; display only). */
  readonly label: string;
  /** The binding's effective tags. */
  readonly tags: readonly Tag[];
  /** The account's primary address, or null. */
  readonly address: string | null;
  readonly category: CategoryName;
  readonly binding: GatewayBinding;
  /** After policy AND the legacy family (see the section header). */
  readonly ops: Readonly<Record<OpClass, boolean>>;
  /** ADDITION to plan §5: the effective policy is read-only (W3 tells disabled{read_only} from disabled{op_disabled}). */
  readonly readOnly: boolean;
  /** ADDITION to plan §5: the effective policy is draft-only (accounts_list access `read-write-draft`). */
  readonly draftOnly: boolean;
}

/** A binding's status (C§10). */
export type BindingStatus = 'ok' | 'not_linked' | 'relink_required' | 'insufficient_scope' | 'circuit_open' | 'config_problem';

/** accounts_list's `access` (after policy). */
export type BindingAccess = 'read-only' | 'read-write' | 'read-write-send' | 'read-write-draft';

/** One category of one account in accounts_list. */
export interface AccountsListCategory {
  readonly tags: readonly Tag[];
  readonly connector: string;
  readonly access: BindingAccess;
  readonly capabilities: readonly string[];
  /** Present only when not 'ok'. */
  readonly status?: BindingStatus;
}

/** The D§9.3 shape of accounts_list. */
export interface AccountsListView {
  readonly accounts: readonly {
    readonly account: AccountId;
    readonly label: string;
    readonly status: BindingStatus;
    readonly categories: Readonly<Partial<Record<CategoryName, AccountsListCategory>>>;
  }[];
  /** The sorted, distinct tags of the listed bindings. */
  readonly tags: readonly Tag[];
}

/** The account whose iCloud connectors share today's breaker in `control`. */
const LEGACY_ICLOUD = 'icloud';
const CATEGORY_ORDER: readonly CategoryName[] = freeze(['mail', 'calendar', 'contacts'] as CategoryName[]);

/** The legacy capability family of (connector, op); null = none (the op is off). */
function legacyFamily(connector: string, op: OpClass): Family | null {
  switch (connector) {
    case 'icloud-mail': return op === 'read' ? 'mail.read' : op === 'write' ? 'mail.write' : 'mail.send';
    case 'graph-mail': return op === 'read' ? 'm365.mail.read' : null;
    case 'gmail-mail': return op === 'read' ? 'gmail.mail.read' : null;
    case 'icloud-calendar': return op === 'read' ? 'calendar.read' : op === 'write' ? 'calendar.write' : null;
    case 'icloud-contacts': return op === 'read' ? 'contacts.read' : op === 'write' ? 'contacts.write' : null;
    default: return null;
  }
}

/** The linked-account provider key of a linked mail connector (today's `linked_accounts` rows), or null. */
function linkedProviderOf(connector: string): LinkedProviderKey | null {
  return connector === 'graph-mail' ? 'm365' : connector === 'gmail-mail' ? 'gmail' : null;
}

function grantSees(grant: GrantView, tags: readonly Tag[]): boolean {
  if (grant === null || typeof grant !== 'object') return false;
  if (grant.tags === '*') return true;
  if (!isArray(grant.tags)) return false;
  const wanted = grant.tags as readonly Tag[];
  return tags.some((t) => wanted.includes(t));
}

/**
 * Every binding `grant` sees, in config order (accounts in file order; per account mail, calendar, contacts), of
 * `category` only when given. An invalid or throwing model → [] (fail closed). Pure (no I/O); fresh frozen objects.
 */
export function visibleBindings(deps: Pick<AppDeps, 'env' | 'cfg'>, grant: GrantView, category?: CategoryName): readonly VisibleBinding[] {
  let model: GatewayConfig;
  try {
    model = getGatewayConfigFor(deps.env, deps.cfg);
  } catch {
    return freeze([] as VisibleBinding[]);
  }
  if (model.mode !== 'synthesized' && model.mode !== 'declared') return freeze([] as VisibleBinding[]);
  const effective = deps.cfg.effective;
  const out: VisibleBinding[] = [];
  for (const a of model.accounts) {
    for (const c of CATEGORY_ORDER) {
      if (category !== undefined && c !== category) continue;
      if (!hasOwn(a.services, c)) continue;
      const b = a.services[c];
      if (b === undefined || !grantSees(grant, b.tags)) continue;
      let policy: EffectivePolicy | null = null;
      try {
        policy = policyForBinding(model, a.id, c);
      } catch {
        policy = null;
      }
      const opOf = (op: OpClass): boolean => {
        if (policy === null || b.ops[op] !== true) return false;
        if (op !== 'read' && policy.readOnly) return false;
        const f = legacyFamily(b.connector, op);
        return f !== null && effective[f] === true;
      };
      out.push(freeze({
        account: a.id,
        label: a.label,
        tags: freeze([...b.tags]),
        address: a.address,
        category: c,
        binding: b,
        ops: freeze({ read: opOf('read'), write: opOf('write'), send: opOf('send') }),
        readOnly: policy === null ? true : policy.readOnly,
        draftOnly: policy === null ? false : policy.draftOnly,
      }));
    }
  }
  return freeze(out);
}

/** `vb.ops[op]` when it is exactly true (own key of a known op only); anything else false. */
export function opEnabled(vb: VisibleBinding, op: OpClass): boolean {
  if (vb === null || typeof vb !== 'object' || (op !== 'read' && op !== 'write' && op !== 'send')) return false;
  const ops = vb.ops;
  return ops !== null && typeof ops === 'object' && hasOwn(ops, op) && ops[op] === true;
}

/** What bindingStatus reads from the Durable Object, at most once each per call (accountsListView shares it). Exported so a
 *  caller that already holds the answers (the owner panel's pages) passes them explicitly instead of a partial state object. */
export interface StatusReads {
  circuitOpen(): Promise<boolean>;
  linked(): Promise<ReadonlySet<string>>;
}

function statusReads(deps: Pick<AppDeps, 'state'>): StatusReads {
  let circuit: Promise<boolean> | null = null;
  let linked: Promise<ReadonlySet<string>> | null = null;
  return {
    circuitOpen: () => (circuit ??= stateCall(deps.state, 'getControl').then((c) => c.circuit.open === true)),
    // The accounts with a stored link (D4c-mail-4's `links`, by account id, as account_info read them before D6b). The legacy
    // `linked_accounts` rows (linkedList) are never read (owner decision 24; test/unit/gateway/oauth/legacy.test.ts).
    linked: () => (linked ??= stateCall(deps.state, 'linkList').then((l) => new Set(l.map((x) => x.account)))),
  };
}

async function statusWith(deps: Pick<AppDeps, 'env' | 'cfg'>, vb: VisibleBinding, reads: StatusReads): Promise<BindingStatus> {
  let model: GatewayConfig;
  try {
    model = getGatewayConfigFor(deps.env, deps.cfg);
    if (policyForBinding(model, vb.account, vb.category) === null) return 'config_problem';
  } catch {
    return 'config_problem';
  }
  const connector = vb.binding.connector;
  const provider = linkedProviderOf(connector);
  if (provider !== null) {
    if (!model.linkedTokenKeyStrong) return 'config_problem';
    return (await reads.linked()).has(vb.account) ? 'ok' : 'not_linked';
  }
  if (vb.account === LEGACY_ICLOUD && connector.startsWith('icloud-')) return (await reads.circuitOpen()) ? 'circuit_open' : 'ok';
  return 'ok';
}


/**
 * A binding's status: config_problem (no effective policy, or a linked connector without a strong LINKED_TOKEN_KEY),
 * not_linked (a linked connector whose account has no stored link in `links`), circuit_open (icloud's connectors: the
 * breaker in `control`), else ok. Reads the Durable Object through stateCall (getControl / linkList); a state failure
 * propagates.
 */
export async function bindingStatus(deps: Pick<AppDeps, 'env' | 'cfg' | 'state'>, vb: VisibleBinding): Promise<BindingStatus> {
  return statusWith(deps, vb, statusReads(deps));
}

/** bindingStatus of each binding, the Durable Object read at most once per kind for all of them (account_info: one
 *  linkList per call, as before D6b). Each entry is the status, or null when its read failed. */
export async function bindingStatuses(deps: Pick<AppDeps, 'env' | 'cfg' | 'state'>, vbs: readonly VisibleBinding[]): Promise<(BindingStatus | null)[]> {
  return bindingStatusesWith(deps, vbs, statusReads(deps));
}

/** bindingStatuses with the Durable Object reads supplied by the caller (each is called at most once per binding and should
 *  share its answer): no state object is needed, so a status that needs a new read fails to compile here instead of quietly
 *  reading as "could not be worked out". An entry is null when its read failed. */
export async function bindingStatusesWith(deps: Pick<AppDeps, 'env' | 'cfg'>, vbs: readonly VisibleBinding[], reads: StatusReads): Promise<(BindingStatus | null)[]> {
  return Promise.all(vbs.map((vb) => statusWith(deps, vb, reads).catch((): null => null)));
}

function accessOf(vb: VisibleBinding): BindingAccess {
  if (!vb.ops.write && !vb.ops.send) return 'read-only';
  if (vb.ops.send) return vb.draftOnly ? 'read-write-draft' : 'read-write-send';
  return 'read-write';
}

/**
 * The accounts_list view (D§9.3) of the bindings `grant` sees (of `category` when given), accounts in config order.
 * `capsOf(connector)` gives the connector manifest's capabilities (the caller passes the registry's; this module does not
 * import the registry, to keep its import closure small). Account status = the first non-ok binding status in category
 * order, else ok; a category carries `status` only when it is not ok. `tags` = the sorted distinct tags of the listed
 * bindings. A state failure propagates.
 */
export async function accountsListView(deps: Pick<AppDeps, 'env' | 'cfg' | 'state'>, grant: GrantView, category: CategoryName | undefined,
  capsOf: (connector: string) => readonly string[]): Promise<AccountsListView> {
  const reads = statusReads(deps);
  const order: AccountId[] = [];
  const byAccount = new Map<AccountId, { label: string; status: BindingStatus; categories: Partial<Record<CategoryName, AccountsListCategory>> }>();
  const tags = new Set<Tag>();
  for (const vb of visibleBindings(deps, grant, category)) {
    const status = await statusWith(deps, vb, reads);
    let entry = byAccount.get(vb.account);
    if (entry === undefined) {
      entry = { label: vb.label, status: 'ok', categories: {} };
      byAccount.set(vb.account, entry);
      order.push(vb.account);
    }
    if (entry.status === 'ok' && status !== 'ok') entry.status = status;
    entry.categories[vb.category] = freeze({
      tags: vb.tags,
      connector: vb.binding.connector,
      access: accessOf(vb),
      capabilities: freeze([...capsOf(vb.binding.connector)]),
      ...(status !== 'ok' ? { status } : {}),
    });
    for (const t of vb.tags) tags.add(t);
  }
  return freeze({
    accounts: freeze(order.map((account) => {
      const e = byAccount.get(account)!;
      return freeze({ account, label: e.label, status: e.status, categories: freeze(e.categories) });
    })),
    tags: freeze([...tags].sort()),
  });
}
