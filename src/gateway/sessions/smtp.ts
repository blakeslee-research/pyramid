// Per-account SMTP session steps (GATEWAY-P4b plan §3; DESIGN §9.2; SEC-26): connect over the pinned submission
// endpoint, the mandatory STARTTLS (egress keeps the pinned hostname for the upgrade) and the login the core runs with
// the password the secrets broker returns at login. Nothing else: the circuit, the lease, the auth-outcome bookkeeping
// and the transaction belong to the `smtp` send recipe (src/gateway/send.ts). It asks the injected egress for a
// transport and never imports the egress module as a value, so it loads under Node for the integration tests.
// S5a: for an account with a `login` object (another provider, or iCloud with its password on the panel) that object decides
// the server: port 465 has TLS from the start (then no STARTTLS is spoken), 587 the mandatory STARTTLS; the password comes from
// the same object (openLogin in ./imap). Nothing here logs or returns a credential.
import type { AppDeps, ServiceContext } from '../../core/context';
import { LIMITS } from '../../core/limits';
import { tcpTargetOf } from '../../core/provider-endpoints';
import type { ByteTransport } from '../../core/transport';
import { SmtpClient } from '../../protocols/smtp/client';
import type { SessionAccount } from '../accounts';
import { connectTimeoutMs, isUnavailable, MIN_RETRY_BUDGET_MS, remainingMs, type OpenedLogin } from './imap';

/**
 * Opens the submission connection of `account` (iCloud's pinned one without a `login`) and runs greeting, EHLO, the mandatory STARTTLS and EHLO again. A connection
 * that dropped during that phase (before AUTH; only EHLO/STARTTLS were sent) gets one more attempt; a missing or failed
 * STARTTLS never does (fail closed). On a server with TLS from the start the greeting and one EHLO are all.
 */
export async function connectSmtp(deps: AppDeps, sctx: ServiceContext, account: SessionAccount): Promise<SmtpClient> {
  const login = account.login ?? null;
  const implicitTls = login !== null && tcpTargetOf(login, 'smtp')?.secureTransport === 'on';
  for (let attempt = 0; ; attempt++) {
    const transport: ByteTransport = login === null
      ? await deps.egress.openTcp('smtp', connectTimeoutMs(sctx))
      : await deps.egress.openTcp('smtp', connectTimeoutMs(sctx), login);
    let client: SmtpClient;
    try {
      client = new SmtpClient(transport, { stepTimeoutMs: LIMITS.smtpStepMs, ehloName: deps.cfg.hostname, deadlineAt: sctx.deadlineAt });
    } catch (e) {
      await transport.close().catch(() => undefined);
      throw e;
    }
    try {
      await client.start(implicitTls ? { implicitTls: true } : {});
      return client;
    } catch (e) {
      await client.close();
      if (attempt === 0 && isUnavailable(e, ['eof', 'read_error']) && remainingMs(sctx) > MIN_RETRY_BUDGET_MS) {
        sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: 'smtp', reason: 'retry_connect', attempt: 1 });
        continue;
      }
      throw e;
    }
  }
}

/** AUTH PLAIN as the account's SMTP login, with the password of `opened` (openLogin of the same account). Errors are the
 *  client's. */
export async function authenticateSmtp(client: SmtpClient, account: SessionAccount, opened: OpenedLogin): Promise<void> {
  await client.authenticate({ user: account.smtpUser, password: opened.password() });
}
