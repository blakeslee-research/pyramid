// Mail sessions for the live iCloud account (DESIGN §9.1 "Session", §9.2, §9.5; SEC-15, SEC-39). A thin wrapper until
// P4c (GATEWAY-P4b plan §3 "Thin wrappers"): the session logic lives in src/gateway/sessions/imap.ts (IMAP) and
// src/gateway/send.ts (the `smtp` send recipe), keyed by account; this module runs them for the account `icloudSessionAccount` returns,
// so the mail service and its tests keep today's names. See those modules for the full sequences, the typed session
// handle (`s.imap`, never the raw client) and the per-account keys (for `icloud`, today's bare keys).
import type { AppDeps, ServiceContext } from '../core/context';
import { icloudSessionAccount } from '../gateway/accounts';
import type { ImapSessionKind, ImapWriteSession } from '../gateway/contract';
import { submitSmtp as submitSmtpFor, type SmtpSubmission } from '../gateway/send';
import { withImapSession as withAccountImapSession, type ImapSession, type ImapSessionOf } from '../gateway/sessions/imap';

export { FOLDER_CACHE_TTL_SEC, MIN_RETRY_BUDGET_MS, READ_RETRY_DELAY_MS } from '../gateway/sessions/imap';
export type { FolderView, ImapSession, ImapSessionOf } from '../gateway/sessions/imap';
export type { SmtpSubmission } from '../gateway/send';

export type SessionKind = ImapSessionKind;
/** The session a write callback receives (its handle adds select, storeFlags, move and append). */
export type WriteImapSession = ImapSession<ImapWriteSession>;

/**
 * Runs `work` on one logged-in IMAP session of the iCloud account. `kind: 'read'` gives a read handle (no write method)
 * and allows one more session after an upstream_unavailable that happened after login; `kind: 'write'` gives a write
 * handle and is never retried. Mail not configured → disabled.
 */
export async function withImapSession<K extends SessionKind, T>(deps: AppDeps, sctx: ServiceContext, kind: K,
  work: (s: ImapSessionOf<K>) => Promise<T>): Promise<T> {
  return withAccountImapSession(deps, sctx, icloudSessionAccount(deps), kind, work);
}

/** Submits one message from the iCloud account over SMTP to exactly `m.recipients` (the `smtp` send recipe). */
export async function submitSmtp(deps: AppDeps, sctx: ServiceContext, m: SmtpSubmission): Promise<void> {
  return submitSmtpFor(deps, sctx, icloudSessionAccount(deps), m);
}
