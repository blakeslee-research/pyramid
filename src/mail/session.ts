// Mail sessions (DESIGN §9.1 "Session", §9.2, §9.5; SEC-15, SEC-39). The only mail code that opens a connection: it
// asks the injected egress (deps.egress, the hard-pinned outbound path) for a transport and never imports the egress
// module as a value, so this file also loads under Node for the integration tests.
//
// One IMAP session per tool call:
//   deadline → credentials → checkCircuit (open → circuit_open, no network I/O) → imap-logins quota (≤ 20/min, else
//   rate_limited) → IMAP lease (≤ cfg.imapMaxConnections, waits ≤ leaseWaitMs, else busy) → connect + greeting (one
//   more connection when the server closed before its greeting) → AUTHENTICATE PLAIN → noteAppleAuth ('failed' only for
//   a genuine credential rejection, 'ok' on success) → work → LOGOUT → close; the lease is released in `finally`,
//   whatever happened. A read session that fails with upstream_unavailable after login gets one more session (500 ms
//   later, deadline permitting); write sessions are never retried.
// SMTP submission: deadline → credentials → checkCircuit → SMTP lease (max 1) → connect + STARTTLS (one more
// connection when it dropped before anything but EHLO was exchanged) → AUTH PLAIN → noteAppleAuth → one transaction to
// exactly the recipients given (the outbound gate's list) → QUIT → close → release. A connection lost after the
// message was transmitted is outcome_unknown with a hint saying the message may or may not have been delivered (Sent holds no copy).
//
// Nothing here logs or returns a credential, an address, a subject or a mailbox name: log records carry reason codes.
import { normalizeAddress } from '../core/address';
import type { MailboxRole } from '../core/config';
import type { AppDeps, ServiceContext } from '../core/context';
import { appleCredentials, credentialFingerprint } from '../core/credentials';
import { randomToken } from '../core/crypto';
import { BridgeError } from '../core/errors';
import { LIMITS } from '../core/limits';
import type { CircuitState, LeaseKind, LeaseResult, QuotaResult } from '../core/state';
import type { ByteTransport } from '../core/transport';
import { IMAP_DEFAULTS, ImapClient, isImapAuthFailure } from '../protocols/imap/client';
import {
  decodeFolderCache, encodeFolderCache, requireRole, resolveFolder, resolveRoles, type FolderEntry, type FolderRoles,
} from '../protocols/imap/folders';
import { validMessageId } from '../protocols/mime/headers';
import { SmtpClient } from '../protocols/smtp/client';

/** LIST results are cached in the Durable Object for 10 minutes (DESIGN §7 tool 2); counts are never cached. */
export const FOLDER_CACHE_TTL_SEC = 600;
/** Pause before the one extra read session (DESIGN §9.5). */
export const READ_RETRY_DELAY_MS = 500;
/** No retry is started with less budget than this left (a retry must be able to log in and do some work). */
export const MIN_RETRY_BUDGET_MS = 2_000;
const LEASE_RETRY_BASE_MS = 250;
const LEASE_RETRY_JITTER_MS = 250;

export type SessionKind = 'read' | 'write';

/** The folder list of the account and the roles resolved from it (overrides, SPECIAL-USE, then names). */
export interface FolderView {
  readonly entries: readonly FolderEntry[];
  readonly roles: FolderRoles;
  /** True when the entries came from the DO cache rather than a LIST on this connection. */
  readonly fromCache: boolean;
}

/** A logged-in IMAP connection plus folder helpers, valid only inside `withImapSession`. */
export interface ImapSession {
  readonly client: ImapClient;
  /** The folder list: the DO cache when present, else LIST (which refreshes the cache). `fresh` forces a LIST. */
  folders(o?: { fresh?: boolean }): Promise<FolderView>;
  /**
   * A user-supplied folder: a role keyword (case-insensitive) or an exact, selectable LIST name → the mailbox name.
   * Unknown → not_found{field}; an unresolved role → unsupported{reason:'folder_role_missing'}. A miss against cached
   * entries re-lists once before failing (the folder may be newer than the cache).
   */
  resolveFolder(input: string, field: string): Promise<string>;
  /** The mailbox holding `role`; unresolved → unsupported{reason:'folder_role_missing'} (after one fresh LIST). */
  roleFolder(role: MailboxRole): Promise<string>;
  /** Drops the cached folder list (a cached mailbox turned out not to exist). Never throws. */
  forgetFolders(): Promise<void>;
}

export interface SmtpSubmission {
  /** The envelope sender: cfg.mail.address. */
  from: string;
  /** Exactly the outbound gate's `recipients`; nothing else is ever given a RCPT TO. */
  recipients: readonly string[];
  /** The composed message (7-bit, CRLF). */
  message: Uint8Array;
  /** Its Message-ID header, for the outcome_unknown hint. */
  messageIdHeader: string;
}

const deadlineError = (): BridgeError => new BridgeError('upstream_unavailable', { reason: 'deadline' });
const stateError = (): BridgeError => new BridgeError('internal', { reason: 'state_unavailable' });
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));

function errName(e: unknown): string {
  return e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
    ? (e as { constructor: { name: string } }).constructor.name : typeof e;
}

function remainingMs(sctx: ServiceContext): number {
  return sctx.deadlineAt - Date.now();
}

/** Throws upstream_unavailable{deadline} once the call's budget is spent or its signal aborted. */
function checkDeadline(sctx: ServiceContext): void {
  if (sctx.signal?.aborted === true || !(remainingMs(sctx) > 0)) throw deadlineError();
}

/** The connect timeout: LIMITS.imapConnectMs, capped by the remaining budget. */
function connectTimeoutMs(sctx: ServiceContext): number {
  checkDeadline(sctx);
  return Math.max(1, Math.min(LIMITS.imapConnectMs, remainingMs(sctx)));
}

function isUnavailable(e: unknown, reasons?: readonly string[]): e is BridgeError {
  return e instanceof BridgeError && e.code === 'upstream_unavailable'
    && (reasons === undefined || reasons.includes(e.detail.reason ?? ''));
}

// ---------------------------------------------------------------------------------------------
// Circuit breaker, quota and leases (Durable Object). Every DO failure before Apple is contacted fails closed.

async function requireCircuitClosed(deps: AppDeps, sctx: ServiceContext, fp: string, svc: 'imap' | 'smtp'): Promise<void> {
  let c: CircuitState;
  try {
    c = await deps.state.checkCircuit(fp);
  } catch (e) {
    sctx.log.error('circuit', { cid: sctx.correlationId, upstream: svc, reason: 'check_failed', errName: errName(e) });
    throw stateError();
  }
  // Anything but an explicitly closed breaker counts as open.
  if (c === null || typeof c !== 'object' || c.open !== false) {
    sctx.log.warn('circuit', { cid: sctx.correlationId, upstream: svc, reason: 'open' });
    throw new BridgeError('circuit_open');
  }
}

/** The breaker signal; advisory, so a DO failure here is logged and never changes the call's outcome. */
async function noteAuth(deps: AppDeps, sctx: ServiceContext, svc: 'imap' | 'smtp', outcome: 'ok' | 'failed', fp: string): Promise<void> {
  try {
    const c = await deps.state.noteAppleAuth(svc, outcome, fp);
    if (outcome === 'failed') {
      sctx.log.warn('circuit', { cid: sctx.correlationId, upstream: svc, reason: c?.open === true ? 'opened' : 'auth_failed' });
    }
  } catch (e) {
    sctx.log.warn('circuit', { cid: sctx.correlationId, upstream: svc, reason: 'note_failed', errName: errName(e) });
  }
}

/** imap-logins: ≤ LIMITS.imapLoginsPerMinute per minute, else rate_limited (retry after the minute window). */
async function consumeLogin(deps: AppDeps, sctx: ServiceContext): Promise<void> {
  let r: QuotaResult;
  try {
    r = await deps.state.consumeQuota('imap-logins', 1, LIMITS.imapLoginsPerMinute, 'minute');
  } catch (e) {
    sctx.log.error('quota', { cid: sctx.correlationId, reason: 'imap-logins', errName: errName(e) });
    throw stateError();
  }
  if (r?.allowed !== true) {
    sctx.log.warn('quota', { cid: sctx.correlationId, upstream: 'imap', reason: 'imap-logins', count: Number(r?.used) });
    const retryAfterSec = Math.max(1, 60 - Math.floor((deps.now() % 60_000) / 1000));
    throw new BridgeError('rate_limited', { reason: 'login_quota', retryAfterSec });
  }
}

async function releaseLease(deps: AppDeps, sctx: ServiceContext, kind: LeaseKind, holder: string): Promise<void> {
  try {
    await deps.state.releaseLease(kind, holder);
  } catch (e) {
    // The lease still expires after LIMITS.imapLeaseTtlMs.
    sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: kind, reason: 'lease_release_failed', errName: errName(e) });
  }
}

/**
 * Takes one of `max` leases of `kind`, retrying every 250–500 ms (jitter) for up to LIMITS.leaseWaitMs (never past the
 * call's deadline); then busy. Returns the holder id to release.
 */
async function acquireLease(deps: AppDeps, sctx: ServiceContext, kind: LeaseKind, max: number): Promise<string> {
  checkDeadline(sctx);
  const holder = `${sctx.correlationId.slice(0, 64)}.${randomToken(9)}`;
  const waitUntil = Math.min(Date.now() + LIMITS.leaseWaitMs, sctx.deadlineAt);
  for (;;) {
    let r: LeaseResult;
    try {
      r = await deps.state.acquireLease(kind, holder, LIMITS.imapLeaseTtlMs, max);
    } catch (e) {
      sctx.log.error('upstream', { cid: sctx.correlationId, upstream: kind, reason: 'lease_failed', errName: errName(e) });
      // The grant may have been recorded before the failure: give it back (harmless when it was not).
      await releaseLease(deps, sctx, kind, holder);
      throw stateError();
    }
    if (r?.granted === true) return holder;
    const now = Date.now();
    if (now >= waitUntil || sctx.signal?.aborted === true) {
      sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: kind, reason: 'lease_busy' });
      throw new BridgeError('busy');
    }
    await sleep(Math.min(LEASE_RETRY_BASE_MS + Math.random() * LEASE_RETRY_JITTER_MS, waitUntil - now));
  }
}

// ---------------------------------------------------------------------------------------------
// Folder cache (`mail:folders`): LIST entries only; roles are always re-derived with the current overrides.

async function readFolderCache(deps: AppDeps, sctx: ServiceContext): Promise<FolderEntry[] | null> {
  try {
    return decodeFolderCache(await deps.state.cacheGet('mail:folders'));
  } catch (e) {
    sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: 'imap', reason: 'folder_cache_read_failed', errName: errName(e) });
    return null;
  }
}

async function writeFolderCache(deps: AppDeps, sctx: ServiceContext, entries: readonly FolderEntry[]): Promise<void> {
  const value = encodeFolderCache(entries);
  if (value === null) return;
  try {
    await deps.state.cachePut('mail:folders', value, FOLDER_CACHE_TTL_SEC);
  } catch (e) {
    sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: 'imap', reason: 'folder_cache_write_failed', errName: errName(e) });
  }
}

function retryableFolderMiss(e: unknown): boolean {
  return e instanceof BridgeError && (e.code === 'not_found' || (e.code === 'unsupported' && e.detail.reason === 'folder_role_missing'));
}

function makeSession(client: ImapClient, deps: AppDeps, sctx: ServiceContext): ImapSession {
  let view: FolderView | null = null;
  const overrides = deps.cfg.mailboxOverrides;

  const folders = async (o: { fresh?: boolean } = {}): Promise<FolderView> => {
    if (view !== null && (o.fresh !== true || !view.fromCache)) return view;
    if (o.fresh !== true) {
      const cached = await readFolderCache(deps, sctx);
      if (cached !== null) {
        view = { entries: cached, roles: resolveRoles(cached, overrides), fromCache: true };
        return view;
      }
    }
    const entries = await client.list();
    await writeFolderCache(deps, sctx, entries);
    view = { entries, roles: resolveRoles(entries, overrides), fromCache: false };
    return view;
  };

  /** Runs `pick` on the folder view; a miss against cached entries is retried once against a fresh LIST. */
  const withRefresh = async <T>(pick: (v: FolderView) => T): Promise<T> => {
    const v = await folders();
    try {
      return pick(v);
    } catch (e) {
      if (!v.fromCache || !retryableFolderMiss(e)) throw e;
      return pick(await folders({ fresh: true }));
    }
  };

  return {
    client,
    folders,
    resolveFolder: (input, field) => withRefresh((v) => resolveFolder(input, v.entries, v.roles, field)),
    roleFolder: (role) => withRefresh((v) => requireRole(v.roles, role)),
    forgetFolders: async () => {
      view = null;
      try {
        await deps.state.cacheDelete('mail:folders');
      } catch (e) {
        sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: 'imap', reason: 'folder_cache_delete_failed', errName: errName(e) });
      }
    },
  };
}

// ---------------------------------------------------------------------------------------------
// IMAP

/**
 * Opens the pinned IMAP connection and reads the greeting. A connection the server closed (or left silent) before its
 * greeting carried no command, so one more connection is tried when the budget allows; nothing else is retried here
 * (the egress already retried failures before the transport opened).
 */
async function connectImap(deps: AppDeps, sctx: ServiceContext): Promise<ImapClient> {
  for (let attempt = 0; ; attempt++) {
    const transport: ByteTransport = await deps.egress.openTcp('imap', connectTimeoutMs(sctx));
    let client: ImapClient;
    try {
      client = new ImapClient(transport, { ...IMAP_DEFAULTS, log: sctx.log, deadlineAt: sctx.deadlineAt, signal: sctx.signal });
    } catch (e) {
      await transport.close().catch(() => undefined);
      throw e;
    }
    try {
      await client.greeting();
      return client;
    } catch (e) {
      await client.close();
      if (attempt === 0 && isUnavailable(e, ['no_greeting']) && remainingMs(sctx) > MIN_RETRY_BUDGET_MS) {
        sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: 'imap', reason: 'retry_no_greeting', attempt: 1 });
        continue;
      }
      throw e;
    }
  }
}

async function runImapSession<T>(deps: AppDeps, sctx: ServiceContext, work: (s: ImapSession) => Promise<T>,
  progress: { loggedIn: boolean }): Promise<T> {
  checkDeadline(sctx);
  const cred = appleCredentials(deps.env, deps.cfg, 'imap');   // the mail login (IMAP_USERNAME), never the DAV one
  const fp = await credentialFingerprint(deps.env);
  await requireCircuitClosed(deps, sctx, fp, 'imap');
  await consumeLogin(deps, sctx);
  const holder = await acquireLease(deps, sctx, 'imap', deps.cfg.imapMaxConnections);
  let client: ImapClient | null = null;
  try {
    client = await connectImap(deps, sctx);
    try {
      await client.login(cred.user, cred.password);
    } catch (e) {
      // Only a refusal of the credentials themselves counts against the breaker (not throttling or outages).
      if (isImapAuthFailure(e)) await noteAuth(deps, sctx, 'imap', 'failed', fp);
      throw e;
    }
    progress.loggedIn = true;
    await noteAuth(deps, sctx, 'imap', 'ok', fp);
    const result = await work(makeSession(client, deps, sctx));
    await client.logout();
    return result;
  } finally {
    if (client !== null) {
      await client.logout();   // best effort; a no-op after a completed LOGOUT or on a broken connection
      await client.close();
    }
    await releaseLease(deps, sctx, 'imap', holder);
  }
}

/**
 * Runs `work` on one logged-in IMAP connection (see the header comment for the full sequence). `kind: 'read'` allows
 * one more session after an upstream_unavailable that happened after login; `work` must then be safe to repeat, which
 * only read-only work is.
 */
export async function withImapSession<T>(deps: AppDeps, sctx: ServiceContext, kind: SessionKind,
  work: (s: ImapSession) => Promise<T>): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    const progress = { loggedIn: false };
    try {
      return await runImapSession(deps, sctx, work, progress);
    } catch (e) {
      const retry = kind === 'read' && attempt === 0 && progress.loggedIn && isUnavailable(e)
        && e.detail.reason !== 'deadline' && sctx.signal?.aborted !== true
        && remainingMs(sctx) > READ_RETRY_DELAY_MS + MIN_RETRY_BUDGET_MS;
      if (!retry) throw e;
      sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: 'imap', reason: 'retry_session', attempt: 1 });
      await sleep(READ_RETRY_DELAY_MS);
    }
  }
}

// ---------------------------------------------------------------------------------------------
// SMTP

/**
 * Opens the pinned submission connection and runs greeting, EHLO, the mandatory STARTTLS and EHLO again. A connection
 * that dropped during that phase (before AUTH; only EHLO/STARTTLS were sent) gets one more attempt; a missing or failed
 * STARTTLS never does (fail closed).
 */
async function connectSmtp(deps: AppDeps, sctx: ServiceContext): Promise<SmtpClient> {
  for (let attempt = 0; ; attempt++) {
    const transport: ByteTransport = await deps.egress.openTcp('smtp', connectTimeoutMs(sctx));
    let client: SmtpClient;
    try {
      client = new SmtpClient(transport, { stepTimeoutMs: LIMITS.smtpStepMs, ehloName: deps.cfg.hostname, deadlineAt: sctx.deadlineAt });
    } catch (e) {
      await transport.close().catch(() => undefined);
      throw e;
    }
    try {
      await client.start();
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

/**
 * The hint of an uncertain SMTP outcome. It matches the meaning of the service's `uncertainSendHint` (the session must
 * not import the service): the Sent folder is NOT a way to find out, because the bridge saves a Sent copy only after
 * a confirmed send.
 */
function uncertainHint(messageIdHeader: string): string {
  return `The message ${messageIdHeader} may or may not have been delivered. Do not retry it automatically. The Sent folder `
    + 'will not contain a copy either way (the bridge saves one only after a confirmed send), so its absence proves nothing.';
}

/**
 * Submits one message over SMTP to exactly `m.recipients` (the caller passes the outbound gate's list, and the
 * client re-validates every address). Never retried once the transaction has started. Errors: circuit_open, busy,
 * upstream_auth_failed (circuit 'failed'), upstream_unavailable{…}, too_large, and outcome_unknown with a hint saying
 * the message may or may not have been delivered (do not retry; Sent holds no copy) when the connection was lost after
 * the message was transmitted.
 */
export async function submitSmtp(deps: AppDeps, sctx: ServiceContext, m: SmtpSubmission): Promise<void> {
  // The envelope is checked before anything is contacted (the client checks it again before MAIL FROM).
  const messageIdHeader = validMessageId(m.messageIdHeader);
  const bare = (a: unknown): boolean => typeof a === 'string' && normalizeAddress(a) === a;
  if (messageIdHeader === null || !(m.message instanceof Uint8Array) || m.message.byteLength === 0 || !bare(m.from)
    || !Array.isArray(m.recipients) || m.recipients.length === 0 || m.recipients.length > LIMITS.maxRecipients
    || !m.recipients.every(bare) || new Set(m.recipients).size !== m.recipients.length) {
    throw new BridgeError('internal', { reason: 'envelope_invalid' });
  }
  checkDeadline(sctx);
  const cred = appleCredentials(deps.env, deps.cfg, 'smtp');   // the mail login (MAIL_ADDRESS), never the DAV one
  const fp = await credentialFingerprint(deps.env);
  await requireCircuitClosed(deps, sctx, fp, 'smtp');
  const holder = await acquireLease(deps, sctx, 'smtp', 1);
  let client: SmtpClient | null = null;
  try {
    client = await connectSmtp(deps, sctx);
    try {
      await client.authenticate(cred);
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'upstream_auth_failed') await noteAuth(deps, sctx, 'smtp', 'failed', fp);
      throw e;
    }
    await noteAuth(deps, sctx, 'smtp', 'ok', fp);
    try {
      await client.send({ from: m.from, recipients: [...m.recipients] }, m.message);
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'outcome_unknown') {
        sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: 'smtp', reason: e.detail.reason ?? 'outcome_unknown' });
        throw new BridgeError('outcome_unknown', { ...e.detail, hint: uncertainHint(messageIdHeader) });
      }
      throw e;
    }
    await client.quit();
  } finally {
    if (client !== null) await client.close();
    await releaseLease(deps, sctx, 'smtp', holder);
  }
}
