// The session accounts the gateway serves (GATEWAY-P4b plan §3 "Per-account sessions"; P4c plan §4 "Per-protocol
// usernames"). Today there is one: the live iCloud account `icloud`. Since P4c (D4c-0) its logins come from the account's
// mail BINDING in the typed config model, obtained for the SAME Config object the caller holds (getGatewayConfigFor):
//  - IMAP logs in as binding.username and SMTP as binding.smtpUsername (null = binding.username). On the live worker
//    the model is synthesized from that Config, whose mail binding carries cfg.mail.imapUser (IMAP_USERNAME, else
//    MAIL_ADDRESS) and cfg.mail.smtpUser (MAIL_ADDRESS): exactly the logins the mail code has always used;
//  - the secret is named, never read (the binding's secret name; the session asks the secrets broker at login);
//  - at most binding.settings.maxConnections IMAP leases; the mailbox overrides are binding.settings.mailboxOverrides.
// The address and the writability still come from the Config, as before. No secret value is ever held here.
//
// S5a: ACCOUNTS AT OTHER PROVIDERS. sessionAccountOf(deps, id) gives the descriptor of `icloud` (as above) or of a provider
// account (a panel account whose bindings name a sealed password, isProviderBinding). A provider account's servers, user
// names and password all come from ONE object, its `login` (PasswordOwner): the session hands it to the egress for the socket
// and to the secrets broker for the password. `icloud` has a `login` too when the owner stored its password on the panel.
// accountDeps(deps, id) is what the category code of that account runs over: the same deps with the account's own Config.
import { connectorSpec } from '../config/connectors';
import { getGatewayConfigFor } from '../config/load';
import { isPanelOAuthApp, type GatewayBinding, type GatewayConfig } from '../config/schema';
import { accountConfig, modelConfigOf, type Config, type Family, type MailboxRole } from '../core/config';
import type { Env } from '../core/env';
import type { AppDeps } from '../core/context';
import { BridgeError } from '../core/errors';
import type { MailAccountKind } from '../core/ids';
import { freeze, hasOwn, isArray } from '../core/intrinsics';
import { policyForBinding, type EffectivePolicy } from '../core/policy';
import type { PasswordOwner } from '../core/provider-endpoints';
import { stateCall, type AccountHealth, type LinkInfo } from '../core/state';
import type { AccountId, CategoryName, OpClass, Tag } from './contract';
import type { AccountKindOf } from './ids';
import {
  grantExceeds, KIND_OF, requestedScopes, scopeAbilities, scopesKnown, type AppProvider, type OAuthApp, type RestKind,
} from './oauth/providers';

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
  /** The NAME of the Worker secret the session reads at login, never its value; null when `login` says where the password is. */
  readonly secret: SessionSecretName | null;
  /** S5a: not null for a provider account, and for `icloud` when its password is stored on the panel. This one object decides
   *  the host the session connects to AND the password it signs in with. Absent or null: iCloud's pinned hosts and `secret`
   *  (the property is then not set at all, so today's descriptor keeps its exact shape). */
  readonly login?: PasswordOwner | null;
  /** At most this many concurrent IMAP sessions (leases) for this account. */
  readonly maxLeases: 1 | 2 | 3;
  /** Role → mailbox name overrides (folder resolution). */
  readonly overrides: Readonly<Partial<Record<MailboxRole, string>>>;
  /** S5a: the generic IMAP connector's accounts: a role no flag tells is looked up in the wider name table
   *  (src/protocols/imap/folders.ts). Absent for iCloud's connector, the deployment's account and a further one alike. */
  readonly wideFolderNames?: true;
  /** S5b: what `icloud`'s cached folder list starts with when its sign-in name comes from the panel (`basics:<name>` and a line
   *  feed), so a list read under another name is a miss (R13). Absent (the property is then not set at all): the config file's
   *  name, and the cached value as before. */
  readonly cacheMark?: string;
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
    // S5a: the panel's password wins over the Worker secret, and is then the only one this session may use.
    secret: cfg.icloudLogin != null ? null : 'APPLE_APP_PASSWORD',
    ...(cfg.icloudLogin != null ? { login: cfg.icloudLogin } : {}),
    maxLeases: max,
    overrides: overrides as Readonly<Partial<Record<MailboxRole, string>>>,
    ...((cfg.icloudIdentity ?? null) !== null ? { cacheMark: `basics:${b.username}\n` } : {}),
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
  const cfg = modelConfigOf(deps.cfg);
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
// S5a: accounts at other providers

/** The prefix of a sealed account password's name (`acct:<account>:<12 hex>`, src/core/secrets.ts). No Worker secret name can
 *  start so (SecretNameZ is upper case), so it tells a panel provider account from everything the config file declares. */
const PASSWORD_REF_PREFIX = 'acct:';

function isProviderSecret(account: string, secret: string | null): boolean {
  return account !== LEGACY_ICLOUD && typeof secret === 'string' && secret.startsWith(`${PASSWORD_REF_PREFIX}${account}:`);
}

/** Whether `vb` belongs to an account at another provider, declared on the panel (its password sealed there). False for
 *  iCloud, Google and Microsoft accounts, and for a password account of the config file. */
export function isProviderBinding(vb: VisibleBinding): boolean {
  return vb !== null && typeof vb === 'object' && isProviderSecret(vb.account, vb.binding.secret);
}

/**
 * The session descriptor of `account`: `icloud` as icloudSessionAccount gives it, or a provider account with a mail service.
 * Null (fail closed: the session answers a bare `disabled` before any network or storage call): no such account, no mail
 * service, or a binding that does not agree with the account's login object (connector, user names). `deps.cfg` may be the
 * request's Config or a scoped one.
 */
export function sessionAccountOf(deps: { readonly env: Env; readonly cfg: Config }, account: string): SessionAccount | null {
  if (account === LEGACY_ICLOUD) return icloudSessionAccount(deps);
  const cfg = accountConfig(deps.cfg, account);
  if (cfg === null || cfg.account === null || cfg.mail === null) return null;
  const login = cfg.account.login;
  const e = login.endpoints;
  if (e.mail === null) return null;
  let b: GatewayBinding | undefined;
  try {
    b = getGatewayConfigFor(deps.env, cfg).accounts.find((a) => a.id === account)?.services.mail;
  } catch {
    b = undefined;
  }
  if (b === undefined || !isProviderSecret(account, b.secret) || b.connector !== (e.kind === 'icloud' ? 'icloud-mail' : 'imap')
    || b.username !== e.user || b.smtpUsername !== e.smtpUser) {
    return null;
  }
  return Object.freeze({
    id: account,
    address: cfg.mail.address,
    imapUser: e.user,
    smtpUser: e.smtpUser ?? e.user,
    secret: null,
    login,
    maxLeases: DEFAULT_MAX_LEASES,
    overrides: cfg.mailboxOverrides,
    ...(b.connector === 'imap' ? { wideFolderNames: true as const } : {}),
    writable: cfg.effective['mail.write'] === true || cfg.effective['mail.send'] === true,
  });
}

/**
 * What the category code of `account` runs over: `deps` with the account's own Config (src/core/config.ts accountConfig) and
 * everything else the same object (state, egress, log, clock, and `mailFilter`: copied when it is there, absent when it is not,
 * so a missing filter is refused below and never served unfiltered). `icloud` answers `deps` ITSELF. An account that is not a
 * provider account → disabled.
 */
export function accountDeps(deps: AppDeps, account: string): AppDeps {
  const cfg = accountConfig(deps.cfg, account);
  if (cfg === null) throw new BridgeError('disabled');
  return cfg === deps.cfg ? deps : { ...deps, cfg };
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
// OPS. `ops[op]` is the binding's configured op (for a panel account: its switch), AND the connector supports the op
// (CONNECTOR_SPECS; panel bindings skip the declared-config check that applies this to file bindings), AND the effective
// policy permits it (read-only turns write and send off; draft-only keeps send on: the send path saves a draft), AND the
// legacy capability family of (connector, op) is on (fail-closed AND until P8; a (connector, op) with no family is off).
// For the Google and Microsoft connectors (Run 2 S2) the family is the provider's (`m365.mail.read`, `gmail.mail.read`:
// on while an enabled panel account uses that provider, LINKED_TOKEN_KEY is strong and CAP_MAIL_READ is on) and, for a
// write or a send, also the deployment's own switch of that op (CAP_MAIL_WRITE, CAP_MAIL_SEND: the ceilings for every
// mail account). A binding whose policy cannot be resolved has every op off.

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

/** A binding's status (C§10). `app_credentials_rejected` (S2 fix pass): Google and Microsoft accounts whose provider last
 *  refused the panel APP's client id or secret (fixed on the Provider apps page, not by signing in again). */
export type BindingStatus = 'ok' | 'not_linked' | 'app_credentials_rejected' | 'relink_required' | 'insufficient_scope' | 'circuit_open'
  | 'config_problem'
  // S5a, password accounts of the panel: no stored password (or, for iCloud, one that cannot be opened); the server refused it last.
  | 'password_missing' | 'password_rejected';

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
  /** Beside a status that is not ok: what the owner must do. Google and Microsoft accounts (restStatusHint) and accounts at
   *  other providers (providerStatusHint); iCloud's only for a panel password that is missing. */
  readonly hint?: string;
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

/**
 * The legacy capability family of (connector, op): `family` must be EFFECTIVE (cfg.effective); `ceiling`, when not null,
 * is a deployment switch that must also be on (cfg.flags: CAP_MAIL_WRITE or CAP_MAIL_SEND for a Google or Microsoft
 * account's write and send; their iCloud-derived effective value would also need iCloud mail to be configured). null =
 * none (the op is off).
 */
function legacyFamily(connector: string, op: OpClass): { readonly family: Family; readonly ceiling: Family | null } | null {
  const only = (family: Family): { family: Family; ceiling: null } => ({ family, ceiling: null });
  switch (connector) {
    case 'icloud-mail': return only(op === 'read' ? 'mail.read' : op === 'write' ? 'mail.write' : 'mail.send');
    case 'graph-mail':
    case 'gmail-mail': {
      const family: Family = connector === 'graph-mail' ? 'm365.mail.read' : 'gmail.mail.read';
      return { family, ceiling: op === 'read' ? null : op === 'write' ? 'mail.write' : 'mail.send' };
    }
    case 'icloud-calendar': return op === 'read' ? only('calendar.read') : op === 'write' ? only('calendar.write') : null;
    case 'icloud-contacts': return op === 'read' ? only('contacts.read') : op === 'write' ? only('contacts.write') : null;
    default: return null;
  }
}

/**
 * S5a: the same for a provider account's binding (isProviderSecret), by its category, whatever its connector: the `other.*`
 * family (on while an enabled provider account has that service, LINKED_TOKEN_KEY is strong and the category's CAP_*_READ is
 * on), and for a write or a send the deployment's own switch as the ceiling. A password account of the config file has none.
 */
function providerFamily(category: CategoryName, op: OpClass): { readonly family: Family; readonly ceiling: Family | null } | null {
  switch (category) {
    case 'mail': return { family: 'other.mail.read', ceiling: op === 'read' ? null : op === 'write' ? 'mail.write' : 'mail.send' };
    case 'calendar': return op === 'send' ? null : { family: 'other.calendar.read', ceiling: op === 'read' ? null : 'calendar.write' };
    case 'contacts': return op === 'send' ? null : { family: 'other.contacts.read', ceiling: op === 'read' ? null : 'contacts.write' };
    default: return null;
  }
}

/** Whether the legacy family of `account`'s binding `b` for `op` is on in `cfg` (see legacyFamily and providerFamily). */
function familyOn(cfg: Pick<Config, 'effective' | 'flags'>, account: string, b: GatewayBinding, op: OpClass): boolean {
  const f = isProviderSecret(account, b.secret) ? providerFamily(b.category, op) : legacyFamily(b.connector, op);
  if (f === null || cfg.effective[f.family] !== true) return false;
  return f.ceiling === null || cfg.flags[f.ceiling] === true;
}

/** Whether the connector supports `op` at all (CONNECTOR_SPECS; an unknown connector supports nothing). */
function connectorSupports(connector: string, op: OpClass): boolean {
  const spec = connectorSpec(connector);
  return spec !== null && spec.ops[op] === true;
}

/** The REST kind of a Google or Microsoft mail connector (`m365` for graph-mail, `gmail` for gmail-mail), or null. */
export function restKindOfConnector(connector: string): RestKind | null {
  return connector === 'graph-mail' ? 'm365' : connector === 'gmail-mail' ? 'gmail' : null;
}

/** The mail account KIND of a mail connector (which first-format message ids its account uses), or null. 'icloud' names the
 *  IMAP id family (`m1.`), which every IMAP account uses. */
export function mailKindOfConnector(connector: string): MailAccountKind | null {
  return connector === 'icloud-mail' || connector === 'imap' ? 'icloud' : restKindOfConnector(connector);
}

/**
 * The id-kind resolver of the tool boundary (src/gateway/ids.ts AccountKindOf): an account's kind is the kind of ITS
 * MAIL BINDING among `bindings` (the visible bindings), never its name. An account without a visible mail binding has
 * none (its mail ids decode to nothing, so they answer invalid_input, as an unknown account's would).
 */
export function accountKindOf(bindings: readonly VisibleBinding[]): AccountKindOf {
  const kinds = new Map<string, MailAccountKind>();
  for (const b of bindings) {
    if (b.category !== 'mail') continue;
    const k = mailKindOfConnector(b.binding.connector);
    if (k !== null) kinds.set(b.account, k);
  }
  return (account: string) => kinds.get(account) ?? null;
}

/** A Google or Microsoft account of the model: its id, its panel app (as OAuth uses it) and its REST kind. */
export interface RestAccount { readonly account: AccountId; readonly app: OAuthApp; readonly kind: RestKind }

/**
 * The panel app of a Google or Microsoft account of `model`, or null: no such account, not an OAuth account, its app
 * missing or not a panel app (a config-file OAuth app names a Worker secret, which S2's token requests never read).
 * Pure; never throws.
 */
export function restAccountOf(model: GatewayConfig, account: AccountId): RestAccount | null {
  try {
    const a = model.accounts.find((x) => x.id === account);
    if (a === undefined || a.auth.kind !== 'oauth2') return null;
    const appId = a.auth.app;
    const app = hasOwn(model.oauthApps, appId) ? model.oauthApps[appId] : undefined;
    if (!isPanelOAuthApp(app)) return null;
    const kind = hasOwn(KIND_OF, app.provider) ? KIND_OF[app.provider] : undefined;
    if (kind === undefined) return null;
    return freeze({ account, kind, app: freeze({ id: appId, provider: app.provider, clientId: app.clientId, authority: app.authority }) });
  } catch {
    return null;
  }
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
  const families = modelConfigOf(deps.cfg);   // the request's families, also when asked over one account's Config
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
        if (policy === null || b.ops[op] !== true || !connectorSupports(b.connector, op)) return false;
        if (op !== 'read' && policy.readOnly) return false;
        return familyOn(families, a.id, b, op);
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

/**
 * What bindingStatus reads from the Durable Object (accountsListView and account_info share one set per call). Exported so
 * a caller that already holds the answers (the owner panel's pages) passes them explicitly instead of a partial state
 * object. The status functions ask `links` at most once per call (the reads should memoise it) and `health` at most once
 * per call, for every Google and Microsoft account of the call at once (in batches of at most 32 accounts).
 */
export interface StatusReads {
  /** icloud's breaker (getControl). */
  circuitOpen(): Promise<boolean>;
  /** The stored sign-ins (linkList: `links` rows without their sealed tokens). The legacy `linked_accounts` rows are never read. */
  links(): Promise<readonly LinkInfo[]>;
  /** The auth health of 1 to 32 distinct accounts (healthFor). */
  health(accounts: readonly string[]): Promise<readonly AccountHealth[]>;
  /** S5a: the names of the sealed values (secretList: names only). Asked only when an account's password is stored on the
   *  panel. Absent: whether a password is there is not judged. */
  secretNames?(): Promise<ReadonlySet<string>>;
}

function statusReads(deps: Pick<AppDeps, 'state'>): StatusReads {
  let circuit: Promise<boolean> | null = null;
  let links: Promise<readonly LinkInfo[]> | null = null;
  let names: Promise<ReadonlySet<string>> | null = null;
  return {
    circuitOpen: () => (circuit ??= stateCall(deps.state, 'getControl').then((c) => c.circuit.open === true)),
    // The per-account `links` rows (D4c-mail-4). The legacy `linked_accounts` rows (linkedList) are never read (owner decision
    // 24; test/unit/gateway/oauth/legacy.test.ts).
    links: () => (links ??= stateCall(deps.state, 'linkList')),
    health: (accounts) => stateCall(deps.state, 'healthFor', [...accounts]),
    secretNames: () => (names ??= stateCall(deps.state, 'secretList').then((l) => new Set(l.map((x) => x.name)))),
  };
}

/** The most accounts one healthFor call takes. */
const HEALTH_BATCH = 32;

/** The status reads of ONE call: `reads` with the health of `accounts` read once, lazily, on the first need. */
interface CallReads {
  readonly reads: StatusReads;
  healthOf(account: string): Promise<AccountHealth | null>;
}

function callReads(reads: StatusReads, accounts: readonly string[]): CallReads {
  const list = [...new Set(accounts)];
  let all: Promise<ReadonlyMap<string, AccountHealth>> | null = null;
  return {
    reads,
    healthOf: async (account) => {
      all ??= (async () => {
        const m = new Map<string, AccountHealth>();
        for (let i = 0; i < list.length; i += HEALTH_BATCH) {
          for (const h of await reads.health(list.slice(i, i + HEALTH_BATCH))) m.set(h.account, h);
        }
        return m;
      })();
      return (await all).get(account) ?? null;
    },
  };
}

/** The accounts among `vbs` whose status may read health: Google, Microsoft and (S5a) other providers. */
function healthAccountsIn(vbs: readonly VisibleBinding[]): string[] {
  return vbs.filter((vb) => restKindOfConnector(vb.binding.connector) !== null || isProviderBinding(vb)).map((vb) => vb.account);
}

/** A REST binding's status and what account_info adds about its sign-in. */
interface RestFacts {
  readonly status: BindingStatus;
  /** The stored sign-in, when one exists. */
  readonly link: LinkInfo | null;
  /** The provider of the account's app, when the app is usable. */
  readonly provider: AppProvider | null;
  /** The stored sign-in allows more than the switches need (owner decision: allowed, reported, blocked per call). */
  readonly overScoped: boolean;
}

/** Whether the health's last error is `code` and newer than its last success. Any other stored code is simply not `code`
 *  (an unknown string never throws here). */
function failedLastWith(h: AccountHealth | null, code: string): boolean {
  if (h === null || h.lastErrorCode !== code || typeof h.lastErrorAt !== 'number') return false;
  return h.lastOkAt === null || h.lastErrorAt > h.lastOkAt;
}

/** Whether the stored sign-in's last failure is newer than its last success (the vault notes invalid_grant and unopenable links). */
function authFailedLast(h: AccountHealth | null): boolean {
  return failedLastWith(h, 'upstream_auth_failed');
}

/**
 * The status of a Google or Microsoft binding (plan 3.13; first match wins): config_problem (no strong LINKED_TOKEN_KEY,
 * or the account's app missing, not a panel app or of another provider than the connector); not_linked (no `links` row);
 * app_credentials_rejected (S2 fix pass B-2: the last auth outcome the vault noted is the provider refusing the APP's
 * client credentials, newer than its last success); relink_required (the row names another provider, holds a scope
 * outside the known universe, or the last auth outcome the vault noted is a failure newer than its last success);
 * insufficient_scope (the stored scopes allow less than an enabled op needs: read; write for a write or a send, whose
 * fallback is a draft; submission for a send unless draft-only is on); else ok. The health is read once per call for
 * every account, as before.
 */
async function restFacts(model: GatewayConfig, vb: VisibleBinding, kind: RestKind, r: CallReads): Promise<RestFacts> {
  const none = (status: BindingStatus): RestFacts => ({ status, link: null, provider: null, overScoped: false });
  if (!model.linkedTokenKeyStrong) return none('config_problem');
  const ra = restAccountOf(model, vb.account);
  if (ra === null || ra.kind !== kind) return none('config_problem');
  const provider = ra.app.provider;
  const link = (await r.reads.links()).find((l) => l.account === vb.account) ?? null;
  if (link === null) return { status: 'not_linked', link: null, provider, overScoped: false };
  const facts = (status: BindingStatus, overScoped = false): RestFacts => ({ status, link, provider, overScoped });
  const health = await r.healthOf(vb.account);
  if (failedLastWith(health, 'app_credentials_rejected')) return facts('app_credentials_rejected');
  if (link.provider !== provider || !scopesKnown(provider, link.scopes)) return facts('relink_required');
  if (authFailedLast(health)) return facts('relink_required');
  const granted = scopeAbilities(provider, link.scopes);
  const ops = vb.ops;
  const overScoped = grantExceeds(provider, link.scopes, requestedScopes(provider, { read: ops.read, write: ops.write, send: ops.send }, vb.draftOnly));
  if ((ops.read && !granted.read) || ((ops.write || ops.send) && !granted.write) || (ops.send && !vb.draftOnly && !granted.send)) {
    return facts('insufficient_scope', overScoped);
  }
  return facts('ok', overScoped);
}

/**
 * S5a: the status of a binding of an account at another provider (first match wins): config_problem (no strong
 * LINKED_TOKEN_KEY: nothing sealed can be opened); password_missing (its sealed password is not there); circuit_open (its own
 * breaker, after refused passwords); password_rejected (the last sign-in was refused, after the last one that worked); else ok.
 */
async function providerStatus(model: GatewayConfig, vb: VisibleBinding, r: CallReads): Promise<BindingStatus> {
  if (!model.linkedTokenKeyStrong) return 'config_problem';
  const names = await r.reads.secretNames?.();
  if (names !== undefined && !names.has(vb.binding.secret ?? '')) return 'password_missing';
  const health = await r.healthOf(vb.account);
  if (health !== null && health.circuit.open === true) return 'circuit_open';
  return authFailedLast(health) ? 'password_rejected' : 'ok';
}

/** S5a: whether iCloud's password is stored on the panel but is not there or cannot be opened (then iCloud is refused; the
 *  Worker secret is not used instead). */
async function panelPasswordMissing(cfg: Config, reads: StatusReads): Promise<boolean> {
  const login = modelConfigOf(cfg).icloudLogin ?? null;
  if (login === null) return false;
  if (!cfg.linkedTokenKeyStrong) return true;
  const names = await reads.secretNames?.();
  return names !== undefined && ![...names].some((n) => n.startsWith(`${PASSWORD_REF_PREFIX}${LEGACY_ICLOUD}:`));
}

async function factsWith(deps: Pick<AppDeps, 'env' | 'cfg'>, vb: VisibleBinding, r: CallReads): Promise<RestFacts> {
  const plain = (status: BindingStatus): RestFacts => ({ status, link: null, provider: null, overScoped: false });
  let model: GatewayConfig;
  try {
    model = getGatewayConfigFor(deps.env, deps.cfg);
    if (policyForBinding(model, vb.account, vb.category) === null) return plain('config_problem');
  } catch {
    return plain('config_problem');
  }
  const connector = vb.binding.connector;
  const kind = restKindOfConnector(connector);
  if (kind !== null) return restFacts(model, vb, kind, r);
  if (isProviderBinding(vb)) return plain(await providerStatus(model, vb, r));
  if (vb.account === LEGACY_ICLOUD && connector.startsWith('icloud-')) {
    if (await panelPasswordMissing(deps.cfg, r.reads)) return plain('password_missing');
    return plain((await r.reads.circuitOpen()) ? 'circuit_open' : 'ok');
  }
  return plain('ok');
}

async function statusWith(deps: Pick<AppDeps, 'env' | 'cfg'>, vb: VisibleBinding, r: CallReads): Promise<BindingStatus> {
  return (await factsWith(deps, vb, r)).status;
}

/**
 * A binding's status: config_problem (no effective policy; for a Google or Microsoft account also a weak
 * LINKED_TOKEN_KEY or an unusable app), not_linked, app_credentials_rejected, relink_required and insufficient_scope (Google and Microsoft
 * accounts: see restFacts), circuit_open (icloud's connectors: the breaker in `control`), else ok. Reads the Durable
 * Object through stateCall (getControl / linkList / healthFor, each only when needed); a state failure propagates.
 */
export async function bindingStatus(deps: Pick<AppDeps, 'env' | 'cfg' | 'state'>, vb: VisibleBinding): Promise<BindingStatus> {
  return statusWith(deps, vb, callReads(statusReads(deps), healthAccountsIn([vb])));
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
  const r = callReads(reads, healthAccountsIn(vbs));
  return Promise.all(vbs.map((vb) => statusWith(deps, vb, r).catch((): null => null)));
}

/** What account_info shows of one binding: its status, a plain hint when it is not ok, and the sign-in (Google, Microsoft). */
export interface BindingDetail {
  readonly status: BindingStatus;
  /** A plain sentence for the owner when the status is not ok (null when ok, and for iCloud's breaker). */
  readonly hint: string | null;
  /** Google and Microsoft accounts: the display address recorded at sign-in (null when not signed in); null otherwise. */
  readonly signedInAs: string | null;
  /** Google and Microsoft accounts: the app's provider; null otherwise. */
  readonly provider: AppProvider | null;
  /** The stored sign-in allows more than the switches need: allowed (owner decision), blocked per call, only reported. */
  readonly overScoped: boolean;
}

/** The plain hint of a Google or Microsoft account's status (no id, scope, secret or provider text). */
export function restStatusHint(status: BindingStatus): string | null {
  switch (status) {
    case 'config_problem': return 'This account cannot be used until the owner fixes its setup on the owner page (Apps and Accounts).';
    case 'not_linked': return 'The owner has not signed in to this account yet (owner page, Accounts).';
    case 'app_credentials_rejected': return 'The provider refused the app this account uses (its client id or secret). The owner must check the app on the owner page (Provider apps); signing in again does not help until then.';
    case 'relink_required': return 'The sign-in no longer works. The owner must sign in to this account again on the owner page (Accounts).';
    case 'insufficient_scope': return 'The sign-in allows less than this account\'s switches turn on. The owner must sign in to the account again on the owner page (Accounts); until then a send is saved as a draft and other calls the sign-in does not allow are refused.';
    default: return null;
  }
}

/** S5a: the plain hint of a provider account's status (no server, user name or address in it). */
export function providerStatusHint(status: BindingStatus): string | null {
  switch (status) {
    case 'config_problem': return 'This account cannot be used until the owner fixes its setup on the owner page (Accounts).';
    case 'password_missing': return 'The password of this account is missing or can no longer be read. The owner must type it again on the owner page (Accounts).';
    case 'password_rejected': return 'The server refused the password of this account. The owner must check it on the owner page (Accounts).';
    case 'circuit_open': return 'Sign-in to this account is paused after several refused passwords. The owner must type the password again or check the connection on the owner page (Accounts).';
    default: return null;
  }
}

/** The hint beside a binding's status: by the kind of its account; iCloud's own statuses have none but a missing password. */
function statusHint(vb: VisibleBinding, status: BindingStatus): string | null {
  if (restKindOfConnector(vb.binding.connector) !== null) return restStatusHint(status);
  return isProviderBinding(vb) || status === 'password_missing' ? providerStatusHint(status) : null;
}

/** bindingStatusesWith with what account_info adds: each entry is the detail, or null when its read failed. */
export async function bindingDetailsWith(deps: Pick<AppDeps, 'env' | 'cfg'>, vbs: readonly VisibleBinding[], reads: StatusReads): Promise<(BindingDetail | null)[]> {
  const r = callReads(reads, healthAccountsIn(vbs));
  return Promise.all(vbs.map(async (vb): Promise<BindingDetail | null> => {
    try {
      const f = await factsWith(deps, vb, r);
      const rest = restKindOfConnector(vb.binding.connector) !== null;
      return freeze({
        status: f.status,
        hint: statusHint(vb, f.status),
        signedInAs: rest && f.link !== null ? f.link.address : null,
        provider: rest ? f.provider : null,
        overScoped: f.overScoped,
      });
    } catch {
      return null;
    }
  }));
}

/** The status reads of a state object (account_info builds its own to share its health read). */
export function stateStatusReads(deps: Pick<AppDeps, 'state'>): StatusReads {
  return statusReads(deps);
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
  const listed = visibleBindings(deps, grant, category);
  const reads = callReads(statusReads(deps), healthAccountsIn(listed));
  const order: AccountId[] = [];
  const byAccount = new Map<AccountId, { label: string; status: BindingStatus; categories: Partial<Record<CategoryName, AccountsListCategory>> }>();
  const tags = new Set<Tag>();
  for (const vb of listed) {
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
      // Google, Microsoft and other providers' accounts: a plain hint beside a status that is not ok (statusHint).
      ...(status !== 'ok' && statusHint(vb, status) !== null ? { hint: statusHint(vb, status)! } : {}),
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
