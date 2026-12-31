// The connection check of an account at another provider (S5a; POST /owner/provider-account/check, the owner's button only).
// It runs for a SAVED account, so a typed password never leaves before the passkey. Per service of the account it signs in
// once and lists: the mail folders with their roles (IMAP), nothing at all for SMTP (sign in and leave: no message), the
// calendars (CalDAV) and the address books (CardDAV). No message, event or contact is read, and nothing is sent or changed
// (rule R10). It goes through the same session, category entry, egress and secrets code as Claude's calls; nothing here
// opens a password or names a host.
//
// The caller passes deps whose settings have this account switched on and read-only, so a switched-off account can be
// checked and nothing could be written even by mistake.
//
// S5b: the same check for iCloud itself (account `icloud`), with the address, the sign-in names and the password in use, whether
// they come from the panel or from the deployment. The seven switches still hold: a service they switch off is not checked.
import { createCalendarEntry } from '../categories/calendar/entry';
import { createContactsEntry } from '../categories/contacts/entry';
import { passwordLoginOf, type MailboxRole } from '../core/config';
import type { AppDeps, ServiceContext } from '../core/context';
import { BridgeError, type ErrorCode } from '../core/errors';
import { davHomeCacheKey } from '../protocols/dav/connector-io';
import { cacheDeleteFor, LEGACY_ACCOUNT, resetCircuitFor } from './account-state';
import { accountDeps, sessionAccountOf } from './accounts';
import { checkSmtp } from './send';
import { withImapSession } from './sessions/imap';

export type CheckService = 'imap' | 'smtp' | 'caldav' | 'carddav';

/** What one service answered. `folders`, `calendars`, `books`: only for the service that lists them, and only when it worked. */
export interface ServiceCheck {
  readonly service: CheckService;
  readonly ok: boolean;
  readonly ms: number;
  /** `view`: a combined folder (all mail, flagged, important), not one a message lives in. */
  readonly folders?: readonly { name: string; role: MailboxRole | null; view: boolean }[];
  readonly calendars?: readonly { name: string; id: string; shared: boolean; readOnly: boolean }[];
  readonly books?: readonly { path: string; name: string; chosen: boolean }[];
  /** A code and a reason code, never upstream text; null when it worked. */
  readonly problem: { code: ErrorCode; reason: string | null } | null;
}

/** The whole check, all services together. */
export const CHECK_BUDGET_MS = 45_000;
/** At most this many folders and calendars are listed. */
const LIST_MAX = 500;
const VIEW_FLAGS: ReadonlySet<string> = new Set(['\\all', '\\flagged', '\\important']);
const UNSELECTABLE_FLAGS: ReadonlySet<string> = new Set(['\\noselect', '\\nonexistent']);

type Found = Pick<ServiceCheck, 'folders' | 'calendars' | 'books'>;

/**
 * Checks each service of the provider account `account`, or of iCloud itself (`icloud`), once. Throws `disabled` (nothing
 * contacted) when there is no such account, or iCloud has neither an address nor a sign-in name. A failing service is reported in
 * its own entry and the others are still tried; so is an iCloud service that a switch for every account turns off, or iCloud
 * without any password, with nothing contacted. The account's sign-in breaker is reset and its cached calendar and address book
 * homes (for iCloud the folder list too) are dropped first (the owner asks for a fresh try); the breaker still stops after three
 * refused passwords.
 */
export async function runProviderCheck(deps: AppDeps, sctx: ServiceContext, account: string): Promise<readonly ServiceCheck[]> {
  const scoped = accountDeps(deps, account);
  const icloud = account === LEGACY_ACCOUNT;
  const login = icloud ? passwordLoginOf(scoped.cfg) ?? null : scoped.cfg.account?.login ?? null;
  if (!icloud && login === null) throw new BridgeError('disabled');
  // The services to check: the account's own; iCloud's where it has the name to sign in with.
  const { mail, dav } = scoped.cfg;
  const has = icloud ? { mail: mail !== null, calendar: dav !== null, contacts: dav !== null }
    : { mail: login?.endpoints.mail != null, calendar: login?.endpoints.calendar != null, contacts: login?.endpoints.contacts != null };
  if (!has.mail && !has.calendar && !has.contacts) throw new BridgeError('disabled');
  const inner: ServiceContext = {
    correlationId: sctx.correlationId, log: sctx.log, signal: sctx.signal,
    deadlineAt: Math.min(sctx.deadlineAt, Date.now() + CHECK_BUDGET_MS),
  };
  try {
    await resetCircuitFor(deps.state, account);
  } catch {
    // Advisory: an open breaker then shows as the problem of each service.
    inner.log.warn('owner_action', { cid: inner.correlationId, reason: 'circuit_reset_failed' });
  }
  // The check starts fresh: a discovered calendar or address book home, kept for up to 24 hours, is dropped, so that what the
  // owner corrected at the provider is looked up again.
  try {
    if (icloud) {
      // iCloud's bare keys, as its connectors and its mail session write them.
      for (const key of [davHomeCacheKey('caldav'), davHomeCacheKey('carddav'), 'mail:folders']) await cacheDeleteFor(deps.state, account, key);
    } else {
      const own = login?.endpoints.kind === 'icloud';
      for (const [connector, service] of [[own ? 'icloud-calendar' : 'caldav', 'caldav'], [own ? 'icloud-contacts' : 'carddav', 'carddav']] as const) {
        await cacheDeleteFor(deps.state, account, `${connector}:${davHomeCacheKey(service)}`);
      }
    }
  } catch {
    inner.log.warn('owner_action', { cid: inner.correlationId, reason: 'cache_reset_failed' });
  }
  const out: ServiceCheck[] = [];
  // iCloud: the switches for every account (S5b) hold for the check too. The calendar and contacts entries ask theirs themselves.
  const on = scoped.cfg.effective;
  const switchedOff = (service: CheckService): boolean => icloud && scoped.cfg.hasApplePassword
    && (service === 'imap' ? !(on['mail.read'] || on['mail.write'] || on['mail.send']) : service === 'smtp' && !on['mail.send']);
  const one = async (service: CheckService, work: () => Promise<Found>): Promise<void> => {
    const started = Date.now();
    try {
      if (inner.signal.aborted || Date.now() >= inner.deadlineAt) throw new BridgeError('upstream_unavailable', { reason: 'deadline' });
      // iCloud with a password neither on the panel nor in the deployment.
      if (icloud && !scoped.cfg.hasApplePassword) throw new BridgeError('disabled', { reason: 'account_password_missing' });
      if (switchedOff(service)) throw new BridgeError('disabled');
      const found = await work();
      out.push({ service, ok: true, ms: Date.now() - started, ...found, problem: null });
    } catch (e) {
      const code: ErrorCode = e instanceof BridgeError ? e.code : 'internal';
      const reason = e instanceof BridgeError ? e.detail.reason ?? null : null;
      inner.log.warn('owner_action', { cid: inner.correlationId, decision: 'provider-check', upstream: service, code });
      out.push({ service, ok: false, ms: Date.now() - started, problem: { code, reason } });
    }
  };
  if (has.mail) {
    await one('imap', async () => {
      const view = await withImapSession(scoped, inner, sessionAccountOf(scoped, account), 'read', (s) => s.folders({ fresh: true }));
      const roleOf = (name: string): MailboxRole | null =>
        (Object.keys(view.roles) as MailboxRole[]).find((r) => view.roles[r] === name) ?? null;
      const folders = view.entries
        .filter((f) => !f.flags.some((x) => UNSELECTABLE_FLAGS.has(x.toLowerCase())))
        .slice(0, LIST_MAX)
        .map((f) => ({ name: f.name, role: roleOf(f.name), view: f.flags.some((x) => VIEW_FLAGS.has(x.toLowerCase())) }));
      return { folders };
    });
    await one('smtp', async () => {
      const session = sessionAccountOf(scoped, account);
      if (session === null) throw new BridgeError('disabled');
      await checkSmtp(scoped, inner, session);
      return {};
    });
  }
  if (has.calendar) {
    await one('caldav', async () => {
      const list = await createCalendarEntry(scoped, inner, account).listCalendars();
      return { calendars: list.slice(0, LIST_MAX).map((c) => ({ name: c.name, id: c.id, shared: c.shared, readOnly: c.readOnly })) };
    });
  }
  if (has.contacts) {
    await one('carddav', async () => {
      const books = await createContactsEntry(scoped, inner, account).books();
      return { books: books.map((b) => ({ path: b.path, name: b.name, chosen: b.chosen })) };
    });
  }
  return out;
}

const UNREACHABLE = 'The server could not be reached, or its certificate was not accepted. Check the server name. Only the standard secure ports and certificates from public authorities work.';

/** Why a service failed, in the owner's words. */
export function checkProblemWords(service: CheckService, code: ErrorCode, reason: string | null): string {
  if (code === 'upstream_auth_failed') return 'The server refused the user name or the password. Check both; most providers need an app password, not your normal one.';
  if (code === 'circuit_open') return 'Not tried: the server refused the password too often just now. Correct the password, then check again.';
  if (code === 'busy') return 'Another connection to this account is open just now. Wait a moment and check again.';
  if (code === 'rate_limited') return 'Too many connections in a short time. Wait a minute and check again.';
  if (reason === 'account_password_missing') return 'No password is stored for this account, or it cannot be opened. Type it again below and save it.';
  if (code === 'disabled') return 'This is switched off for this deployment, so it was not checked.';
  if (reason === 'auth_plain_missing' || reason === 'auth_unavailable') return 'The server offers no way to sign in that Pyramid supports.';
  if (reason === 'starttls_missing') return 'The server offers no encryption on port 587, so nothing was sent to it. Try port 465.';
  if (reason === 'deadline' || reason === 'connect_timeout' || reason === 'no_greeting' || reason === 'timeout') return 'The server did not answer in time.';
  if (reason === 'redirect_rejected' || reason === 'href_foreign' || reason === 'discovery_invalid') {
    return 'The server pointed to an address Pyramid does not accept, usually another server name. Add that name under “More” in “Servers and password”, then check again.';
  }
  if (service === 'caldav' || service === 'carddav') {
    const what = service === 'caldav' ? 'calendar' : 'contacts';
    if (code === 'not_found' || reason === 'addressbook_missing' || reason === 'dav_response') {
      return `No ${what} service was found at this address. Check the ${what} server’s address.`;
    }
    if (code === 'upstream_unavailable') return `The ${what} server could not be reached, or did not answer as a ${what} server does. Check the address.`;
  }
  if (code === 'upstream_unavailable') return UNREACHABLE;
  return 'It did not work, for a reason Pyramid cannot name.';
}
