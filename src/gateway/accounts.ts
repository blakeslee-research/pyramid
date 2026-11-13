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
import type { GatewayBinding } from '../config/schema';
import type { Config, MailboxRole } from '../core/config';
import type { Env } from '../core/env';
import type { AccountId } from './contract';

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
 * INTERIM (removed in the mail-category deploy, where session instances are built from bindings only): the descriptor
 * derived from the parsed Config, byte for byte the pre-P4c function. Used only when the model has no icloud mail
 * binding to read (see icloudSessionAccount).
 */
function configSessionAccount(cfg: Config, mail: MailConfig): SessionAccount {
  const e = cfg.effective;
  return Object.freeze({
    id: 'icloud',
    address: mail.address,
    imapUser: mail.imapUser,
    smtpUser: mail.smtpUser,
    secret: 'APPLE_APP_PASSWORD',
    maxLeases: cfg.imapMaxConnections,
    overrides: cfg.mailboxOverrides,
    writable: e['mail.write'] === true || e['mail.send'] === true,
  });
}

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
 * The `icloud` session account, or null when mail is not configured (the session then answers `disabled`, as today)
 * or when a declared icloud mail binding cannot be served by the iCloud session (fail closed, see above).
 *
 * The model is the one getGatewayConfigFor gives for `deps.cfg` (memoized per Config object, so no per-call
 * validation). When it has no icloud mail binding to read (it threw, it is invalid, it has no icloud account, the
 * account has no mail binding: in synthesis exactly when the Apple password is missing), the Config-derived
 * descriptor is returned, as before P4c (INTERIM, see configSessionAccount): reads stay exactly as available as today.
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
  return binding === undefined ? configSessionAccount(cfg, cfg.mail) : bindingSessionAccount(cfg, cfg.mail, binding);
}
