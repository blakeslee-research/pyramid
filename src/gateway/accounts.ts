// The session accounts the gateway serves in P4b (GATEWAY-P4b plan §3 "Per-account sessions"). Today there is one: the
// live iCloud account `icloud`, built from the parsed Config exactly as today's mail code derives it:
//  - IMAP logs in as cfg.mail.imapUser (IMAP_USERNAME, else MAIL_ADDRESS) and SMTP as cfg.mail.smtpUser (MAIL_ADDRESS),
//    which is the rule the mail code has always followed (IMAP and SMTP use different names);
//  - the secret is named, never read: `APPLE_APP_PASSWORD` (the session asks the secrets broker for it at login);
//  - at most cfg.imapMaxConnections IMAP leases; the mailbox overrides are cfg.mailboxOverrides.
// Reading the usernames and the secret name from the gateway binding instead of Config waits for P4c (the binding model
// has one username per binding, while iCloud logs in with three: plan §9 item 7). No secret value is ever held here.
import type { Config, MailboxRole } from '../core/config';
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

/** The `icloud` session account, or null when mail is not configured (the session then answers `disabled`, as today). */
export function icloudSessionAccount(cfg: Config): SessionAccount | null {
  if (cfg.mail === null) return null;
  const e = cfg.effective;
  return Object.freeze({
    id: 'icloud',
    address: cfg.mail.address,
    imapUser: cfg.mail.imapUser,
    smtpUser: cfg.mail.smtpUser,
    secret: 'APPLE_APP_PASSWORD',
    maxLeases: cfg.imapMaxConnections,
    overrides: cfg.mailboxOverrides,
    writable: e['mail.write'] === true || e['mail.send'] === true,
  });
}
