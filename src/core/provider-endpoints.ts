// Where the password of an account may go (Run 2, S5a): the servers and user names of one password account, the text and hash
// a sealed password is bound to, and the two questions the egress asks before a socket or a request (which host and port for
// IMAP or SMTP; is this DAV host one of the account's). Pure: no I/O; imports only the hash.
//
// ONE OBJECT DECIDES HOST AND PASSWORD (rule R4): src/core/egress.ts and src/core/secrets.ts both take a PasswordOwner; no
// call names a host and a password separately. Whether a host is acceptable at all is checkProviderHost in ./owner-host.
import { sha256Hex } from './crypto';

/** 'standard': any provider that speaks the standard protocols. 'icloud': an Apple Account, always at Apple's own servers. */
export type ProviderKind = 'standard' | 'icloud';

/** The mail servers. IMAP is always port 993 with TLS from the start. */
export interface MailServers {
  /** A bare lowercase DNS name. */
  readonly imapHost: string;
  /** A bare lowercase DNS name. */
  readonly smtpHost: string;
  /** 465: TLS from the start; 587: STARTTLS, mandatory. */
  readonly smtpPort: 465 | 587;
}

/** One DAV service (calendar or contacts), always https on port 443. */
export interface DavServer {
  /** `https://host/` or `https://host/path`, exactly as the URL parser writes it (checkProviderRoot). */
  readonly root: string;
  /** 0 to 4 further bare host names the server may send Pyramid to (redirects, principal, home, collections). For kind
   *  'icloud' always empty: Apple's partition hosts are allowed by davHostAllowed itself. */
  readonly hosts: readonly string[];
}

/** Everything that decides where an account's password goes. */
export interface ProviderEndpoints {
  readonly kind: ProviderKind;
  /** The sign-in name for every service. '' only in ICLOUD_PANEL_LOGIN, whose names are deployment variables. */
  readonly user: string;
  /** The sign-in name for SMTP when it differs; null: `user`. */
  readonly smtpUser: string | null;
  readonly mail: MailServers | null;
  readonly calendar: DavServer | null;
  readonly contacts: DavServer | null;
}

/** The account a stored password belongs to, with the servers it may be sent to: the login object. */
export interface PasswordOwner {
  /** The account id; 'icloud' only for ICLOUD_PANEL_LOGIN. */
  readonly account: string;
  readonly endpoints: ProviderEndpoints;
}

const NO_HOSTS: readonly string[] = Object.freeze([]);

/** Apple's servers, the only ones an account of kind 'icloud' may have (as src/core/egress.ts has them for iCloud itself). */
export const ICLOUD_SERVERS: { readonly mail: MailServers; readonly calendar: DavServer; readonly contacts: DavServer } = Object.freeze({
  mail: Object.freeze({ imapHost: 'imap.mail.me.com', smtpHost: 'smtp.mail.me.com', smtpPort: 587 as const }),
  calendar: Object.freeze({ root: 'https://caldav.icloud.com/', hosts: NO_HOSTS }),
  contacts: Object.freeze({ root: 'https://contacts.icloud.com/', hosts: NO_HOSTS }),
});

/** The login of the deployment's own iCloud account when its password is stored on the panel. `user` is '': the user names
 *  are deployment variables and are handed to the login by the caller. */
export const ICLOUD_PANEL_LOGIN: PasswordOwner = Object.freeze({
  account: 'icloud',
  endpoints: Object.freeze({
    kind: 'icloud' as const, user: '', smtpUser: null,
    mail: ICLOUD_SERVERS.mail, calendar: ICLOUD_SERVERS.calendar, contacts: ICLOUD_SERVERS.contacts,
  }),
});

/** Canonical JSON (sorted keys, no whitespace) of one DAV service; the extra hosts sorted and without repeats. */
function davText(d: DavServer | null): { hosts: string[]; root: string } | null {
  return d === null ? null : { hosts: [...new Set(d.hosts)].sort(), root: d.root };
}

/**
 * The canonical JSON of everything that decides where the password goes: kind, user, SMTP user, the IMAP host, the SMTP host
 * and port, both DAV roots and their extra hosts. Two endpoints with the same text are the same destination. The form is
 * PINNED: a change makes every stored password unopenable.
 */
export function endpointsText(e: ProviderEndpoints): string {
  // The members in code-unit order, so this is the canonical form of src/settings/canonical.ts without importing it.
  return JSON.stringify({
    calendar: davText(e.calendar),
    contacts: davText(e.contacts),
    kind: e.kind,
    mail: e.mail === null ? null : { imapHost: e.mail.imapHost, smtpHost: e.mail.smtpHost, smtpPort: e.mail.smtpPort },
    smtpUser: e.smtpUser,
    user: e.user,
  });
}

/** sha256 hex (64 characters) of endpointsText, UTF-8. */
export function endpointsHash(e: ProviderEndpoints): Promise<string> {
  return sha256Hex(endpointsText(e));
}

/**
 * The one socket `o` may open for `service`, or null when it has no mail service. IMAP: port 993, TLS from the start. SMTP:
 * 465 with TLS from the start, or 587 with STARTTLS. Kind 'icloud': always Apple's servers, whatever the object says.
 * The host itself is judged by the caller (checkProviderHost, again before the socket).
 */
export function tcpTargetOf(o: PasswordOwner, service: 'imap' | 'smtp'):
  { hostname: string; port: 993 | 465 | 587; secureTransport: 'on' | 'starttls' } | null {
  const e = o.endpoints;
  if (e.mail === null) return null;
  const mail = e.kind === 'icloud' ? ICLOUD_SERVERS.mail : e.mail;
  if (service === 'imap') return { hostname: mail.imapHost, port: 993, secureTransport: 'on' };
  if (service !== 'smtp') return null;
  if (mail.smtpPort === 465) return { hostname: mail.smtpHost, port: 465, secureTransport: 'on' };
  return mail.smtpPort === 587 ? { hostname: mail.smtpHost, port: 587, secureTransport: 'starttls' } : null;
}

/** Apple's DAV hosts per service: the entry host and the partitions `p<1-3 digits>-…`. */
const ICLOUD_DAV_HOST_RE: Readonly<Record<'caldav' | 'carddav', RegExp>> = Object.freeze({
  caldav: /^(?:p\d{1,3}-)?caldav\.icloud\.com$/,
  carddav: /^(?:p\d{1,3}-)?contacts\.icloud\.com$/,
});

/** The host of a DAV root, or null when it is not an https URL. */
function rootHost(root: string): string | null {
  try {
    const u = new URL(root);
    return u.protocol === 'https:' ? u.host : null;
  } catch {
    return null;
  }
}

/**
 * Whether a request of `service` may go to `host` (a bare lowercase host name) with this account's password: the root's host
 * or one of the service's own extra hosts, compared exactly; for kind 'icloud' Apple's entry host and partition hosts of that
 * service. False when the account does not have the service. A host with a port is never allowed.
 */
export function davHostAllowed(o: PasswordOwner, service: 'caldav' | 'carddav', host: string): boolean {
  const e = o.endpoints;
  const d = service === 'caldav' ? e.calendar : service === 'carddav' ? e.contacts : null;
  if (d === null || typeof host !== 'string' || host === '' || host.includes(':')) return false;
  if (e.kind === 'icloud') return ICLOUD_DAV_HOST_RE[service].test(host);
  return host === rootHost(d.root) || d.hosts.includes(host);
}
