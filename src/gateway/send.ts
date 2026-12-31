// The `smtp` send recipe (GATEWAY-P4b plan §3; DESIGN §9.2; SEC-18, SEC-26, SEC-38, SEC-85): today's submitSmtp
// (src/mail/session.ts before P4b), moved and keyed by account. The core alone sends: the caller passes exactly the
// outbound gate's recipients and the composed bytes; nothing else is ever given a RCPT TO.
//
//   envelope check (nothing contacted on a bad one) → [account that may not write → disabled{read_only}] → deadline →
//   the account and its secret (missing → disabled) → fingerprint → checkCircuitFor(account) → SMTP lease (max 1) →
//   connect + STARTTLS (one more connection when it dropped before anything but EHLO was exchanged) → AUTH PLAIN →
//   noteAuthFor → one transaction to exactly the recipients given → QUIT → close → release. A connection lost after
//   the message was transmitted is outcome_unknown with a hint saying the message may or may not have been delivered
//   (Sent holds no copy). Never retried once the transaction has started.
// S5a: `account` may be an account at another provider: its login object gives the server and the password (./sessions/smtp).
// checkSmtp runs the same steps up to the sign-in for the owner page's connection check, and no transaction.
// Nothing here logs or returns a credential, an address, a subject or a message: log records carry reason codes.
import { normalizeAddress } from '../core/address';
import type { AppDeps, ServiceContext } from '../core/context';
import { BridgeError } from '../core/errors';
import { LIMITS } from '../core/limits';
import { validMessageId } from '../protocols/mime/headers';
import type { SmtpClient } from '../protocols/smtp/client';
import { noteAuthOutcome, requireCircuitClosed } from './account-state';
import type { SessionAccount } from './accounts';
import { accountContext, acquireLease, checkDeadline, openLogin, releaseLease, requireAccountSecret, requireWritable } from './sessions/imap';
import { authenticateSmtp, connectSmtp } from './sessions/smtp';

export interface SmtpSubmission {
  /** The envelope sender: the account's address. */
  from: string;
  /** Exactly the outbound gate's `recipients`; nothing else is ever given a RCPT TO. */
  recipients: readonly string[];
  /** The composed message (7-bit, CRLF). */
  message: Uint8Array;
  /** Its Message-ID header, for the outcome_unknown hint. */
  messageIdHeader: string;
}

/**
 * The hint of an uncertain SMTP outcome. It matches the meaning of the mail service's `uncertainSendHint` (the recipe
 * must not import the service): the Sent folder is NOT a way to find out, because the bridge saves a Sent copy only
 * after a confirmed send.
 */
function uncertainHint(messageIdHeader: string): string {
  return `The message ${messageIdHeader} may or may not have been delivered. Do not retry it automatically. The Sent folder `
    + 'will not contain a copy either way (the bridge saves one only after a confirmed send), so its absence proves nothing.';
}

/**
 * One signed-in SMTP connection of `account`: credential → circuit → the account's one SMTP lease → connect (TLS) → AUTH PLAIN →
 * noteAuth → `work` → QUIT → close → release.
 */
async function withSmtp(deps: AppDeps, sctx: ServiceContext, account: SessionAccount, work: (client: SmtpClient) => Promise<void>): Promise<void> {
  const opened = await openLogin(deps, account);
  const fp = opened.fingerprint;
  const c = accountContext(deps, sctx, account);
  await requireCircuitClosed(c, 'smtp', fp);
  const holder = await acquireLease(deps, sctx, account, 'smtp', 1);
  let client: SmtpClient | null = null;
  try {
    client = await connectSmtp(deps, sctx, account);
    try {
      await authenticateSmtp(client, account, opened);
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'upstream_auth_failed') await noteAuthOutcome(c, 'smtp', 'failed', fp);
      throw e;
    }
    await noteAuthOutcome(c, 'smtp', 'ok', fp);
    await work(client);
    await client.quit();
  } finally {
    if (client !== null) await client.close();
    await releaseLease(deps, sctx, account, 'smtp', holder);
  }
}

/** Signs in to `account`'s submission server and leaves (the owner's connection check): no transaction, so nothing is sent
 *  whatever the account may do. Errors: as submitSmtp's up to the sign-in. */
export async function checkSmtp(deps: AppDeps, sctx: ServiceContext, account: SessionAccount): Promise<void> {
  requireAccountSecret(deps, account);
  checkDeadline(sctx);
  await withSmtp(deps, sctx, account, async () => undefined);
}

/**
 * Submits one message for `account` over SMTP to exactly `m.recipients` (the caller passes the outbound gate's list,
 * and the client re-validates every address). Errors: disabled, circuit_open, busy, upstream_auth_failed (circuit
 * 'failed'), upstream_unavailable{…}, too_large, and outcome_unknown with a hint saying the message may or may not have
 * been delivered (do not retry; Sent holds no copy) when the connection was lost after the message was transmitted.
 */
export async function submitSmtp(deps: AppDeps, sctx: ServiceContext, maybeAccount: SessionAccount | null, m: SmtpSubmission): Promise<void> {
  // The envelope is checked before anything is contacted (the client checks it again before MAIL FROM).
  const messageIdHeader = validMessageId(m.messageIdHeader);
  const bare = (a: unknown): boolean => typeof a === 'string' && normalizeAddress(a) === a;
  if (messageIdHeader === null || !(m.message instanceof Uint8Array) || m.message.byteLength === 0 || !bare(m.from)
    || !Array.isArray(m.recipients) || m.recipients.length === 0 || m.recipients.length > LIMITS.maxRecipients
    || !m.recipients.every(bare) || new Set(m.recipients).size !== m.recipients.length) {
    throw new BridgeError('internal', { reason: 'envelope_invalid' });
  }
  const account = requireAccountSecret(deps, maybeAccount);
  requireWritable(account);
  checkDeadline(sctx);
  await withSmtp(deps, sctx, account, async (client) => {
    try {
      await client.send({ from: m.from, recipients: [...m.recipients] }, m.message);
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'outcome_unknown') {
        sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: 'smtp', reason: e.detail.reason ?? 'outcome_unknown' });
        throw new BridgeError('outcome_unknown', { ...e.detail, hint: uncertainHint(messageIdHeader) });
      }
      throw e;
    }
  });
}
