// Per-account IMAP sessions (GATEWAY-P4b plan §3 "Per-account sessions", §4(c), §4(d); DESIGN §9.1 "Session", §9.5;
// SEC-15, SEC-39, SEC-84, SEC-90, SEC-100). Today's src/mail/session.ts logic, keyed by account: the core runs the
// circuit check, the login quota, the lease, TLS and the login, and the caller only ever sees a frozen session handle.
// It asks the injected egress (deps.egress, the hard-pinned outbound path) for a transport and never imports the egress
// module as a value, so this file also loads under Node for the integration tests.
//
// One IMAP session per call:
//   [write session on an account that is not writable → disabled{read_only}, nothing contacted] → deadline → the
//   account and its secret (missing → disabled) → fingerprint → checkCircuitFor(account) (open → circuit_open, no
//   network I/O) → login quota (≤ 20/min per account, else rate_limited) → IMAP lease (≤ account.maxLeases, waits
//   ≤ leaseWaitMs with 250–500 ms jitter, else busy) → connect + greeting (one more connection when the server closed
//   before its greeting) → AUTHENTICATE PLAIN with the password the secrets broker returns at login → noteAuthFor
//   ('failed' only for a genuine credential rejection, 'ok' on success) → work → LOGOUT → close; the lease is released
//   in `finally`, whatever happened. A read session that fails with upstream_unavailable after login gets one more
//   session (500 ms later, deadline permitting); write sessions are never retried.
// S5a: `account` may be an account at another provider (or `icloud` with its password stored on the panel). Its `login` object is
// then the ONLY source of the host (handed to the egress) and of the password (openLogin, read once per session and before the
// breaker is asked, because the breaker knows a password by its fingerprint); a password that is missing or cannot be opened
// answers disabled{account_password_missing} before anything is contacted, never another password. Without `login`: as before.
// Keys come from src/gateway/account-state.ts (storageKeyFor): for `icloud` they are today's bare keys (`imap`,
// `imap-logins`, `mail:folders`), so the Durable Object sees today's calls with checkCircuit/noteAppleAuth replaced by
// checkCircuitFor/noteAuthFor('icloud', …) at the same points.
//
// The handle (`ImapSession.imap`) is a frozen object of closures over the client: a read session's handle has no write
// method at all, the client itself is created for the same kind and refuses a write or SELECT (SEC-100), and once `work`
// has returned every handle method throws internal{session_closed}. It never exposes the client, login, logout, close,
// LIST or a raw command; the folder list stays with the session helpers (folders/resolveFolder/roleFolder), which the
// handle also exposes as the same closures (D4c-mail-1), over a view that is deep-frozen when built.
//
// internal{state_method_missing} (deploy skew) is rethrown unchanged by every gating call and by the folder-cache read
// and write. Two advisory calls only log it (at error level, reason `state_method_missing`): the lease release in
// `finally` and forgetFolders, because both can run after an upstream write completed and must not turn it into a
// reported failure (supervisor decision, WC; the lease expires by its TTL).
//
// Nothing here logs or returns a credential, an address, a subject or a mailbox name: log records carry reason codes.
import type { MailboxRole } from '../../core/config';
import type { AppDeps, ServiceContext } from '../../core/context';
import { randomToken } from '../../core/crypto';
import { BridgeError } from '../../core/errors';
import { freeze } from '../../core/intrinsics';
import { LIMITS } from '../../core/limits';
import { endpointsHash } from '../../core/provider-endpoints';
import { accountLogin, loginPassword, secretFingerprint, secretPresent } from '../../core/secrets';
import type { LeaseResult, QuotaResult } from '../../core/state';
import type { ByteTransport } from '../../core/transport';
import { IMAP_DEFAULTS, ImapClient, isImapAuthFailure } from '../../protocols/imap/client';
import {
  decodeFolderCache, encodeFolderCache, requireRole, resolveFolder, resolveRoles, type FolderEntry, type FolderRoles,
} from '../../protocols/imap/folders';
import {
  acquireLeaseFor, cacheDeleteFor, cacheGetFor, cachePutFor, consumeLoginFor, isStateMethodMissing, LEGACY_ACCOUNT, noteAuthOutcome,
  releaseLeaseFor, requireCircuitClosed, stateFailure, type AccountStateContext, type LeaseService,
} from '../account-state';
import type { SessionAccount } from '../accounts';
import type { ImapMoveResult, ImapReadSession, ImapSessionKind, ImapWriteSession } from '../contract';

/** LIST results are cached in the Durable Object for 10 minutes (DESIGN §7 tool 2); counts are never cached. */
export const FOLDER_CACHE_TTL_SEC = 600;
/** Pause before the one extra read session (DESIGN §9.5). */
export const READ_RETRY_DELAY_MS = 500;
/** No retry is started with less budget than this left (a retry must be able to log in and do some work). */
export const MIN_RETRY_BUDGET_MS = 2_000;
const LEASE_RETRY_BASE_MS = 250;
const LEASE_RETRY_JITTER_MS = 250;
/** The folder-list cache key (bare for `icloud`, `c:<account>:mail:folders` otherwise). */
const FOLDER_CACHE_KEY = 'mail:folders';

/** The folder list of the account and the roles resolved from it (overrides, SPECIAL-USE, then names). */
export interface FolderView {
  readonly entries: readonly FolderEntry[];
  readonly roles: FolderRoles;
  /** True when the entries came from the DO cache rather than a LIST on this connection. */
  readonly fromCache: boolean;
}

/**
 * A logged-in IMAP session, valid only inside `withImapSession`: the typed handle plus the folder helpers. `H` is
 * ImapReadSession for a read session (no write method can be named) and ImapWriteSession for a write session.
 */
export interface ImapSession<H extends ImapReadSession = ImapReadSession> {
  readonly imap: H;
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

/** The session a callback of `kind` receives. */
export type ImapSessionOf<K extends ImapSessionKind> = K extends 'write' ? ImapSession<ImapWriteSession> : ImapSession<ImapReadSession>;

// ---------------------------------------------------------------------------------------------
// Core session steps (shared with the SMTP session and the send recipe)

const deadlineError = (): BridgeError => new BridgeError('upstream_unavailable', { reason: 'deadline' });
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));

export function errName(e: unknown): string {
  return e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
    ? (e as { constructor: { name: string } }).constructor.name : typeof e;
}

export function remainingMs(sctx: ServiceContext): number {
  return sctx.deadlineAt - Date.now();
}

/** Throws upstream_unavailable{deadline} once the call's budget is spent or its signal aborted. */
export function checkDeadline(sctx: ServiceContext): void {
  if (sctx.signal?.aborted === true || !(remainingMs(sctx) > 0)) throw deadlineError();
}

/** The connect timeout: LIMITS.imapConnectMs, capped by the remaining budget. */
export function connectTimeoutMs(sctx: ServiceContext): number {
  checkDeadline(sctx);
  return Math.max(1, Math.min(LIMITS.imapConnectMs, remainingMs(sctx)));
}

export function isUnavailable(e: unknown, reasons?: readonly string[]): e is BridgeError {
  return e instanceof BridgeError && e.code === 'upstream_unavailable'
    && (reasons === undefined || reasons.includes(e.detail.reason ?? ''));
}

/** The account-state context of one call (circuit helpers). */
export function accountContext(deps: AppDeps, sctx: ServiceContext, account: SessionAccount): AccountStateContext {
  return { state: deps.state, log: sctx.log, cid: sctx.correlationId, account: account.id };
}

/**
 * Gives a lease back. Advisory: a failure is logged and never changes the call's outcome (the lease expires after
 * LIMITS.imapLeaseTtlMs). internal{state_method_missing} is the one approved exception to "never swallow it": this runs
 * in `finally` after the work, possibly after an upstream write completed, which must not be reported as a failure;
 * it is logged at error level under its own reason instead.
 */
export async function releaseLease(deps: AppDeps, sctx: ServiceContext, account: SessionAccount, svc: LeaseService, holder: string): Promise<void> {
  try {
    await releaseLeaseFor(deps.state, account.id, svc, holder);
  } catch (e) {
    if (isStateMethodMissing(e)) {
      sctx.log.error('upstream', { cid: sctx.correlationId, upstream: svc, reason: 'state_method_missing', errName: errName(e) });
      return;
    }
    sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: svc, reason: 'lease_release_failed', errName: errName(e) });
  }
}

/**
 * Takes one of `max` leases of `svc` for the account, retrying every 250–500 ms (jitter) for up to LIMITS.leaseWaitMs
 * (never past the call's deadline); then busy. A Durable Object failure fails closed (internal{state_unavailable}, or
 * state_method_missing unchanged) after giving back a grant that may have been recorded. Returns the holder id.
 */
export async function acquireLease(deps: AppDeps, sctx: ServiceContext, account: SessionAccount, svc: LeaseService, max: number): Promise<string> {
  checkDeadline(sctx);
  const holder = `${sctx.correlationId.slice(0, 64)}.${randomToken(9)}`;
  const waitUntil = Math.min(Date.now() + LIMITS.leaseWaitMs, sctx.deadlineAt);
  for (;;) {
    let r: LeaseResult;
    try {
      r = await acquireLeaseFor(deps.state, account.id, svc, holder, LIMITS.imapLeaseTtlMs, max);
    } catch (e) {
      sctx.log.error('upstream', {
        cid: sctx.correlationId, upstream: svc, reason: isStateMethodMissing(e) ? 'state_method_missing' : 'lease_failed', errName: errName(e),
      });
      // The grant may have been recorded before the failure: give it back (harmless when it was not).
      await releaseLease(deps, sctx, account, svc, holder);
      throw stateFailure(e);
    }
    if (r?.granted === true) return holder;
    const now = Date.now();
    if (now >= waitUntil || sctx.signal?.aborted === true) {
      sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: svc, reason: 'lease_busy' });
      throw new BridgeError('busy');
    }
    await sleep(Math.min(LEASE_RETRY_BASE_MS + Math.random() * LEASE_RETRY_JITTER_MS, waitUntil - now));
  }
}

/**
 * The account's secret must be set before anything is contacted (missing account or secret → disabled, as today's
 * credential lookup answered at this point). Only presence is read here; the value is read at login. S5a: an account with a
 * `login` keeps its password sealed in the Durable Object: openLogin reads it, and refuses when it is not there.
 */
export function requireAccountSecret(deps: AppDeps, account: SessionAccount | null): SessionAccount {
  if (account === null) throw new BridgeError('disabled');
  if ((account.login ?? null) !== null) return account;
  if (account.secret === null || !secretPresent(deps.env, account.secret)) throw new BridgeError('disabled');
  return account;
}

/** What one login needs: the password's fingerprint for the breaker, and the password itself, asked for at the login step. */
export interface OpenedLogin { readonly fingerprint: string; password(): string }

/**
 * The credential of `account` for ONE session or submission. With a `login` object (S5a) the sealed password and its
 * fingerprint are read together, for exactly that object; missing or unopenable → disabled{account_password_missing}. Else the
 * Worker secret: its fingerprint now, its value when the login asks (loginSecret).
 */
export async function openLogin(deps: AppDeps, account: SessionAccount): Promise<OpenedLogin> {
  const login = account.login ?? null;
  if (login === null) {
    if (account.secret === null) throw new BridgeError('disabled');
    return { fingerprint: await secretFingerprint(deps.env, account.secret), password: () => loginSecret(deps, account) };
  }
  const opened = await accountLogin(deps.env, login);
  if (opened === null) throw new BridgeError('disabled', { reason: 'account_password_missing' });
  return { fingerprint: opened.fingerprint, password: () => opened.password };
}

/** The Worker secret for a login the core runs (IMAP LOGIN, SMTP AUTH), read from the broker at login. Missing, or an account
 *  whose password is not a Worker secret (S5a) → disabled. */
export function loginSecret(deps: AppDeps, account: SessionAccount): string {
  if (account.secret === null || (account.login ?? null) !== null) throw new BridgeError('disabled');
  const password = loginPassword(deps.env, account.secret);
  if (password === null) throw new BridgeError('disabled');
  return password;
}

/** SEC-84: a write session (or a send) for an account that may not write is refused before any network or storage call. */
export function requireWritable(account: SessionAccount | null): void {
  if (account !== null && account.writable !== true) throw new BridgeError('disabled', { reason: 'read_only' });
}

// ---------------------------------------------------------------------------------------------
// Login quota (Durable Object). Every DO failure before the upstream is contacted fails closed.

/** imap-logins of the account: ≤ LIMITS.imapLoginsPerMinute per minute, else rate_limited (retry after the minute window). */
async function consumeLogin(deps: AppDeps, sctx: ServiceContext, account: SessionAccount): Promise<void> {
  let r: QuotaResult;
  try {
    r = await consumeLoginFor(deps.state, account.id, LIMITS.imapLoginsPerMinute);
  } catch (e) {
    sctx.log.error('quota', { cid: sctx.correlationId, reason: isStateMethodMissing(e) ? 'state_method_missing' : 'imap-logins', errName: errName(e) });
    throw stateFailure(e);
  }
  if (r?.allowed !== true) {
    sctx.log.warn('quota', { cid: sctx.correlationId, upstream: 'imap', reason: 'imap-logins', count: Number(r?.used) });
    const retryAfterSec = Math.max(1, 60 - Math.floor((deps.now() % 60_000) / 1000));
    throw new BridgeError('rate_limited', { reason: 'login_quota', retryAfterSec });
  }
}

// ---------------------------------------------------------------------------------------------
// Folder cache (`mail:folders` of the account): LIST entries only; roles are always re-derived with the overrides.

/**
 * S5a: a provider account's list is stored behind the name of its sealed password, which hashes every server and user name:
 * a list read before one of those changed, or under an earlier account of this id, is another server's and is a miss (its
 * flags decide what a folder rule hides). iCloud: the mark of its descriptor (S5b: the panel's sign-in name), or '' while its
 * names are the config file's.
 */
async function folderCacheMark(account: SessionAccount): Promise<string> {
  const login = account.login ?? null;
  if (login === null || account.id === LEGACY_ACCOUNT) return account.cacheMark ?? '';
  return `acct:${account.id}:${(await endpointsHash(login.endpoints)).slice(0, 12)}\n`;
}

async function readFolderCache(deps: AppDeps, sctx: ServiceContext, account: SessionAccount): Promise<FolderEntry[] | null> {
  try {
    const stored = await cacheGetFor(deps.state, account.id, FOLDER_CACHE_KEY);
    const mark = await folderCacheMark(account);
    return decodeFolderCache(typeof stored === 'string' && stored.startsWith(mark) ? stored.slice(mark.length) : null);
  } catch (e) {
    if (isStateMethodMissing(e)) throw e;
    sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: 'imap', reason: 'folder_cache_read_failed', errName: errName(e) });
    return null;
  }
}

async function writeFolderCache(deps: AppDeps, sctx: ServiceContext, account: SessionAccount, entries: readonly FolderEntry[]): Promise<void> {
  const value = encodeFolderCache(entries);
  if (value === null) return;
  try {
    await cachePutFor(deps.state, account.id, FOLDER_CACHE_KEY, (await folderCacheMark(account)) + value, FOLDER_CACHE_TTL_SEC);
  } catch (e) {
    if (isStateMethodMissing(e)) throw e;
    sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: 'imap', reason: 'folder_cache_write_failed', errName: errName(e) });
  }
}

function retryableFolderMiss(e: unknown): boolean {
  return e instanceof BridgeError && (e.code === 'not_found' || (e.code === 'unsupported' && e.detail.reason === 'folder_role_missing'));
}

// ---------------------------------------------------------------------------------------------
// The handle

interface Lifetime { closed: boolean }

const sessionClosed = (): BridgeError => new BridgeError('internal', { reason: 'session_closed' });

/** Today's MoveResult with the Map made plain `[source uid, destination uid]` pairs (contract amendment 3). */
function plainMove(r: { method: 'move' | 'copy'; uidValidity: number | null; newUids: ReadonlyMap<number, number> }): ImapMoveResult {
  const pairs = [...r.newUids].map(([from, to]) => Object.freeze([from, to] as const));
  return Object.freeze({ method: r.method, uidValidity: r.uidValidity, newUids: Object.freeze(pairs) });
}

/**
 * The session's folder helpers (D4c-mail-1, plan §2.2): the SAME closures the session object exposes, so the handle and
 * the session share one view memo (one folder-cache read per session, exactly as before).
 */
export interface FolderHelpers {
  readonly folders: ImapSession['folders'];
  readonly resolveFolder: ImapSession['resolveFolder'];
  readonly roleFolder: ImapSession['roleFolder'];
  readonly forgetFolders: ImapSession['forgetFolders'];
}

/**
 * The folder view, DEEP-FROZEN (D4c-mail-1, plan §2.2): the view object, its entries array, every entry and every
 * entry's flag list, and the roles record (resolveRoles already freezes it). The view is shared between calls of one
 * session and, through the typed handle, with connector code; no core consumer mutates it (every reader in
 * src/mail/service.ts and src/protocols/imap/folders.ts only reads, filters into new arrays or iterates). The entries are
 * this session's own fresh objects (decodeFolderCache or client.list() build them per call), so they are frozen in place.
 */
function frozenView(entries: FolderEntry[], roles: FolderRoles, fromCache: boolean): FolderView {
  for (const e of entries) {
    freeze(e.flags);
    freeze(e);
  }
  return freeze({ entries: freeze(entries), roles: freeze(roles), fromCache });
}

/**
 * The frozen handle over `client`: exactly the methods the mail service uses, each a closure (no client, no login,
 * logout, close, LIST or raw command is reachable from it), plus the session's folder helpers (`f`, the same closures
 * the session object holds). A read handle has no write method at all. After the work has returned every method throws
 * internal{session_closed} and `usable` is false.
 */
export function imapHandle(client: ImapClient, kind: 'read', life: Lifetime, f: FolderHelpers): ImapReadSession;
export function imapHandle(client: ImapClient, kind: 'write', life: Lifetime, f: FolderHelpers): ImapWriteSession;
export function imapHandle(client: ImapClient, kind: ImapSessionKind, life: Lifetime, f: FolderHelpers): ImapReadSession | ImapWriteSession;
export function imapHandle(client: ImapClient, kind: ImapSessionKind, life: Lifetime, f: FolderHelpers): ImapReadSession | ImapWriteSession {
  if (kind !== 'read' && kind !== 'write') throw new BridgeError('internal');
  const live = (): void => { if (life.closed) throw sessionClosed(); };
  const h: Record<string, unknown> = {
    // The folder helpers: the session's own closures (no extra LIST, no other cache access), refused once closed.
    folders: async (o?: { fresh?: boolean }) => { live(); return f.folders(o); },
    resolveFolder: async (input: string, field: string) => { live(); return f.resolveFolder(input, field); },
    roleFolder: async (role: MailboxRole) => { live(); return f.roleFolder(role); },
    forgetFolders: async (): Promise<void> => { live(); return f.forgetFolders(); },
    capability: async (): Promise<readonly string[]> => { live(); return Object.freeze([...client.capabilities]); },
    hasCapability: (name: string): boolean => { live(); return client.hasCapability(name); },
    status: async (mailbox: string) => { live(); return client.status(mailbox); },
    examine: async (mailbox: string, o?: { expectUidValidity?: number }) => { live(); return client.examine(mailbox, o); },
    search: async (c: Parameters<ImapReadSession['search']>[0], limit: number) => { live(); return client.search(c, limit); },
    fetchSummaries: async (uids: readonly number[], o?: { snippetBytes?: number }) => { live(); return client.fetchSummaries(uids, o); },
    fetchSize: async (uid: number) => { live(); return client.fetchSize(uid); },
    fetchBody: async (uid: number, o?: { partialBytes?: number }) => { live(); return client.fetchBody(uid, o); },
  };
  if (kind === 'write') {
    Object.assign(h, {
      select: async (mailbox: string, o?: { expectUidValidity?: number }) => { live(); return client.select(mailbox, o); },
      storeFlags: async (uids: readonly number[], op: '+' | '-', flags: Parameters<ImapWriteSession['storeFlags']>[2]) => {
        live();
        return client.storeFlags(uids, op, flags);
      },
      move: async (uids: readonly number[], dest: string): Promise<ImapMoveResult> => { live(); return plainMove(await client.move(uids, dest)); },
      append: async (mailbox: string, message: Uint8Array, flags: Parameters<ImapWriteSession['append']>[2]) => {
        live();
        return client.append(mailbox, message, flags);
      },
    });
  }
  Object.defineProperty(h, 'usable', { enumerable: true, get: (): boolean => !life.closed && client.usable });
  return Object.freeze(h) as unknown as ImapReadSession | ImapWriteSession;
}

function makeSession(client: ImapClient, kind: ImapSessionKind, deps: AppDeps, sctx: ServiceContext, account: SessionAccount,
  life: Lifetime): ImapSession<ImapReadSession | ImapWriteSession> {
  let view: FolderView | null = null;
  const overrides = account.overrides;
  const rolesOf = (entries: readonly FolderEntry[]): FolderRoles =>
    (account.wideFolderNames === true ? resolveRoles(entries, overrides, { wideNames: true }) : resolveRoles(entries, overrides));

  const folders = async (o: { fresh?: boolean } = {}): Promise<FolderView> => {
    if (life.closed) throw sessionClosed();
    if (view !== null && (o.fresh !== true || !view.fromCache)) return view;
    if (o.fresh !== true) {
      const cached = await readFolderCache(deps, sctx, account);
      if (cached !== null) {
        view = frozenView(cached, rolesOf(cached), true);
        return view;
      }
    }
    const entries = await client.list();
    await writeFolderCache(deps, sctx, account, entries);
    view = frozenView(entries, rolesOf(entries), false);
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

  const helpers: FolderHelpers = {
    folders,
    resolveFolder: (input: string, field: string) => withRefresh((v) => resolveFolder(input, v.entries, v.roles, field)),
    roleFolder: (role: MailboxRole) => withRefresh((v) => requireRole(v.roles, role)),
    forgetFolders: async (): Promise<void> => {
      view = null;
      try {
        await cacheDeleteFor(deps.state, account.id, FOLDER_CACHE_KEY);
      } catch (e) {
        // Approved exception to "never swallow state_method_missing": the mail service calls this between mailbox
        // groups after earlier groups were already written, so it must not fail the call; logged at error level.
        if (isStateMethodMissing(e)) {
          sctx.log.error('upstream', { cid: sctx.correlationId, upstream: 'imap', reason: 'state_method_missing', errName: errName(e) });
          return;
        }
        sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: 'imap', reason: 'folder_cache_delete_failed', errName: errName(e) });
      }
    },
  };

  return Object.freeze({
    imap: imapHandle(client, kind, life, helpers),
    folders: helpers.folders,
    resolveFolder: helpers.resolveFolder,
    roleFolder: helpers.roleFolder,
    forgetFolders: helpers.forgetFolders,
  });
}

// ---------------------------------------------------------------------------------------------
// IMAP

/**
 * Opens the pinned IMAP connection for a client of `kind` and reads the greeting. A connection the server closed (or
 * left silent) before its greeting carried no command, so one more connection is tried when the budget allows; nothing
 * else is retried here (the egress already retried failures before the transport opened).
 */
async function connectImap(deps: AppDeps, sctx: ServiceContext, kind: ImapSessionKind, account: SessionAccount): Promise<ImapClient> {
  const login = account.login ?? null;
  for (let attempt = 0; ; attempt++) {
    const transport: ByteTransport = login === null
      ? await deps.egress.openTcp('imap', connectTimeoutMs(sctx))
      : await deps.egress.openTcp('imap', connectTimeoutMs(sctx), login);
    let client: ImapClient;
    try {
      client = new ImapClient(transport, { ...IMAP_DEFAULTS, kind, log: sctx.log, deadlineAt: sctx.deadlineAt, signal: sctx.signal });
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

async function runImapSession<T>(deps: AppDeps, sctx: ServiceContext, maybeAccount: SessionAccount | null, kind: ImapSessionKind,
  work: (s: ImapSession<ImapReadSession | ImapWriteSession>) => Promise<T>, progress: { loggedIn: boolean }): Promise<T> {
  checkDeadline(sctx);
  const account = requireAccountSecret(deps, maybeAccount);
  const opened = await openLogin(deps, account);
  const fp = opened.fingerprint;
  const c = accountContext(deps, sctx, account);
  await requireCircuitClosed(c, 'imap', fp);
  await consumeLogin(deps, sctx, account);
  const holder = await acquireLease(deps, sctx, account, 'imap', account.maxLeases);
  let client: ImapClient | null = null;
  const life: Lifetime = { closed: false };
  try {
    client = await connectImap(deps, sctx, kind, account);
    try {
      await client.login(account.imapUser, opened.password());
    } catch (e) {
      // Only a refusal of the credentials themselves counts against the breaker (not throttling or outages).
      if (isImapAuthFailure(e)) await noteAuthOutcome(c, 'imap', 'failed', fp);
      throw e;
    }
    progress.loggedIn = true;
    await noteAuthOutcome(c, 'imap', 'ok', fp);
    const result = await work(makeSession(client, kind, deps, sctx, account, life));
    life.closed = true;
    await client.logout();
    return result;
  } finally {
    life.closed = true;
    if (client !== null) {
      await client.logout();   // best effort; a no-op after a completed LOGOUT or on a broken connection
      await client.close();
    }
    await releaseLease(deps, sctx, account, 'imap', holder);
  }
}

/**
 * Runs `work` on one logged-in IMAP session of `account` (see the header comment for the full sequence). `kind: 'read'`
 * hands out a read handle over a read client and allows one more session after an upstream_unavailable that happened
 * after login (`work` must then be safe to repeat, which only read-only work is); `kind: 'write'` hands out a write
 * handle and is never retried. `account` null (mail not configured) → disabled.
 */
export async function withImapSession<K extends ImapSessionKind, T>(deps: AppDeps, sctx: ServiceContext, account: SessionAccount | null,
  kind: K, work: (s: ImapSessionOf<K>) => Promise<T>): Promise<T> {
  if (kind !== 'read' && kind !== 'write') throw new BridgeError('internal');
  if (kind === 'write') {
    requireAccountSecret(deps, account);   // a missing account or secret answers a bare disabled, as the live code did
    requireWritable(account);
  }
  const run = work as (s: ImapSession<ImapReadSession | ImapWriteSession>) => Promise<T>;
  for (let attempt = 0; ; attempt++) {
    const progress = { loggedIn: false };
    try {
      return await runImapSession(deps, sctx, account, kind, run, progress);
    } catch (e) {
      const retry = kind === 'read' && attempt === 0 && progress.loggedIn && isUnavailable(e)
        && e.detail.reason !== 'deadline'
        // D6b FIX D-FIX-NORETRY: a connector answer that failed its own schema check is deterministic; a second session
        // would meet the same answer, so a read is not retried on it (it used to log retry_session and run again).
        && e.detail.reason !== 'connector_output_invalid'
        // The owner's mail filter could not decide: not a session failure, and a second session would ask the model again.
        && e.detail.reason !== 'mail_filter_unavailable' && sctx.signal?.aborted !== true
        && remainingMs(sctx) > READ_RETRY_DELAY_MS + MIN_RETRY_BUDGET_MS;
      if (!retry) throw e;
      sctx.log.warn('upstream', { cid: sctx.correlationId, upstream: 'imap', reason: 'retry_session', attempt: 1 });
      await sleep(READ_RETRY_DELAY_MS);
    }
  }
}
