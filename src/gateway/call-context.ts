// The call context of a mail call (GATEWAY-CONTRACTS C§2.2 `CallContext`, C§2.3 `Checked`; D4c-mail plan §1.3, §2.1
// rules 3 and 4, §2.2, §2.4). Core. `runMailCall` is what the iCloud mail service facade (src/mail/service.ts) calls once
// per tool call, after it validated the input, checked the family and resolved the write policy: it opens the call's ONE
// IMAP session where the old service opened it, builds the connector handles, the connector, the checked connector and the
// call context inside that session, runs the category operation, and ends everything in `finally`. "The old service" in
// this file is src/mail/service.ts as it was at commit 20dd784, before it became the facade; that version is kept as the
// test oracle test/oracle/mail-service-head.ts.
//
// The second entry point, `runRestMailCall` (S2; the last section, "REST mail calls", which has its own header), is what
// the mail entry calls once per tool call of a REST account (a panel account signed in with Microsoft or Google), reads
// and writes alike: no session; handles that ENFORCE the REST connector's declaration over the token vault's raw request,
// with the per-call abilities the core computes (restCallAbilities); a recorder of the errors raised below the connector;
// and the same call context as iCloud, whose send runs the binding's REST recipe (src/gateway/rest-send.ts). Both entry
// points share the checked-connector factory, the error sanitizer, the context and the compile cache.
//
//   runMailCall(deps, sctx, { tool, kind, policy? }, (ctx, conn) => operation(ctx, conn, …))
//
//  1. A write call without a policy → internal{policy_unavailable} (the facade always passes writePolicy()).
//  2. The account, from the binding only (icloudSessionAccount). Null → withImapSession(…, null, …) answers exactly as
//     in the old service: a bare `disabled` (a read call checks its deadline first), before any network or storage call.
//  3. The wiring, before the session (a failure is internal and one `internal_error` log line, with no storage call and
//     no egress): the legacy account's mail binding; its connector's manifest from the CONNECTORS table (a missing entry
//     fails closed); the route checker, compiled once per isolate (per declaration and public hostname) and bound to the
//     binding's settings per call; the declaration's base capabilities, all in the mail vocabulary.
//  4. withImapSession(deps, sctx, account, kind, …): the old service's placement and arguments, so the circuit, login
//     quota, lease, login, read retry, LOGOUT and lease release are its own, by construction.
//  5. Inside it, per attempt (a read retry re-runs ALL of this, so nothing of a failed attempt is seen by the next):
//     the session scope (session-scope.ts) over the logged-in session; createConnectorHandles with the scope's opener,
//     `() => Date.now()` as the clock (the service deadline is wall-clock), the service log, correlation id, deadline and
//     signal, and the call's expansion budget; the connector from the manifest's `create`; the checked connector; the
//     context; `fn`; then, in `finally`, the context, the checked connector, the handle instance and the scope are ended.
//
// THE CHECKED CONNECTOR (rule 3, SEC-79), built by checkedMailConnector (exported: the test kit builds it the same way).
// One method per row of the mail module's method table (module.ts MAIL_CONNECTOR_METHODS), nothing else (a
// null-prototype frozen object: no other name, not even an inherited one, can be called through it); an optional method
// the connector lacks is absent (undefined, C§2.3), a required one makes the call fail closed before `fn` runs. Each
// call: refused after the call ended (internal{session_closed}); a write method in a read call → internal{read_session};
// a method whose `requires` capability the binding lacks → unsupported{capability_missing}; then every argument is copied
// into frozen plain data (strings, numbers, booleans, null, plain and null-prototype objects, arrays; a byte array is
// copied), so the connector holds nothing of the category's or the context's; then the connector's method runs, its
// promise is awaited ONCE (the only use of the raw result besides the parse), and the result is parsed with the row's
// output schema: the category receives ONLY the parse output, a fresh copy all the way down, byte arrays copied too
// (dto.ts), so the connector holds no reference into what the category uses (update's first fatal error included: the
// category builds its error from that copy's data). A result that does not parse, or
// whose first fatal error (update's `firstFatal`) the connector's declaration does not entitle it to (below) →
// upstream_unavailable{reason:'connector_output_invalid'} (C§10) and ONE error line `upstream` {cid, connector, tool,
// method: <connector method>, route: <path of the first issue, e.g. `$.items.0.local`>, code: <zod issue code>, reason:
// 'connector_output_invalid'}: declared keys and indices only, never a value. Being an upstream_unavailable after login,
// in a READ call it lets withImapSession run its one read retry (a new session, a new attempt), as any
// upstream_unavailable does; the retry meets the same answer and that is what is returned.
// WRITE SESSIONS ONLY INSIDE WRITE-DECLARED METHODS: while a method whose row's `op` is not 'read' runs, the checked
// connector holds the session scope's write gate open (entered before the method is called, left once its promise has
// settled); the scope refuses a write session, and every write command of one already handed out, while the gate is
// closed (session-scope.ts). The real connector's read methods ask for read sessions only, so nothing changes for it.
//
// THE ERROR SANITIZER (rule 4). Whatever a connector method, `create` or `capabilities` throws:
//  - an error the CORE session raised in this call (recorded by the session scope at the moment it was raised, by
//    identity, and FROZEN by the scope at that moment: the error object and its detail all the way down, so no write
//    to it can succeed, before or after this check, however long after the raise) passes through as the SAME object
//    when its detail is within the closed rules below, which every error the session layer raises is (so client, folder
//    and session errors reach the client byte-identical to the old service's, and the operation, the service, the log lines and the
//    renderer read exactly what was checked; the login, lease, circuit and login-quota refusals happen before any
//    connector exists and never meet the sanitizer). As a second line, one that no longer matches the scope's record is
//    replaced by the error as raised (+ one log line); one whose detail the rules would change can only carry a value
//    the connector chose (the session's resolveFolder echoes the `field` it is given) and keeps only the well-formed
//    fields, in a new error (+ one log line). The rules for a core error's detail (keptErrorDetail): `field` in
//    MAIL_ERROR_FIELDS, `reason` /^[a-z][a-z0-9_]{0,40}$/, `limit` an integer 0..LIMITS.backupMaxTotalBytes,
//    `retryAfterSec` an integer 1..3600; no hint (the session never attaches one) and nothing else (a linked call's
//    checked connector also keeps the token vault's closed hints and two token-answer reasons: coreDetailRules, see
//    "Linked mail calls");
//  - a genuine BridgeError of the connector (its prototype exactly BridgeError.prototype; `code` and `detail` own data
//    properties) must lie within the CLOSED CONNECTOR ERROR VOCABULARY (dto.ts MAIL_CONNECTOR_ERRORS, the same shape as
//    update's firstFatal, so the two paths cannot disagree): a connector code, only the detail keys of that code, a
//    reason from that code's closed list, `field` in MAIL_ERROR_FIELDS, `limit` and `retryAfterSec` in range, a hint
//    only with the linked code and reason it belongs to; and then within what its DECLARATION entitles it to (the same
//    check as for firstFatal): the OAuth-only codes and the linked-provider reasons and hints only for a declaration
//    with auth {kind: 'oauth2', provider} and only that provider's (an IMAP declaration may attach no hint at all; the
//    mail category's own hints are never a connector's). Within → a NEW BridgeError the core builds with the same code
//    and the parsed detail fields (strings and numbers, by value) in the existing order, never the connector's object: the
//    connector holds no reference to it or to anything in it, so whatever it later does to the error it threw changes
//    nothing; accessors never run;
//  - anything else (a non-error, a primitive, an error with an accessor `code` or `detail`, a code, key, reason or hint
//    outside the vocabulary, another class, a subclass of BridgeError) → the bare internal error, with one
//    `internal_error` line {cid, connector, tool, method, reason: 'connector_error', errName, code?}: `errName` a closed
//    token ('bridge_error', 'error' for anything whose prototype chain holds Error.prototype, 'other'), never a name the
//    connector chose; `code` only when it is an ErrorCode.
//
// THE CONTEXT (CallContext<MailCapability>), per attempt. Storage calls are made exactly as the old service made them
// (directly on deps.state, not through stateCall, so a missing method fails as it did there):
//  - quota(action, n, detail?) (D6b: through chargeQuota, src/gateway/quotas.ts; one scope = the following, exactly): no cap → state.countQuota(action, n), best effort (a failure
//    is the warn line `quota` {cid, reason: action, decision: 'count_failed', errName}); a cap →
//    state.consumeQuota(action, n, cap, 'utc-day') (a failure: the error line `quota` {cid, reason, errName} and
//    internal{state_unavailable}); refused → the warn line `quota` {cid, reason, count: used} and
//    daily_cap_reached{...detail, limit}. One action per call, in the order the category asks.
//  - quotaAllows(action, n): the same, answering false instead of refusing (the old service's sendAllowedToday). An
//    answer of yes for `send` (with no cap configured it counts and answers yes, as in the old service) allows n
//    submissions in THIS call (below).
//  THE SEND TOOL. Submission belongs to the tool whose category hook declares its outbound kind as email (hooks.ts
//  mailHooks.outbound, read from CATEGORIES.mail.hooks: exactly mail_send). In any other call, outbound(),
//  compose('send', …) and send() refuse with internal{gate_mismatch} before anything else (no uuid or clock is drawn, no
//  storage call, no connection); the draft tool composes drafts only, and a send that falls back to a draft composes
//  the draft form within the send tool's own call, so no real operation meets these refusals.
//  - compose(mode, request): composeMessage with the account address (normalizeAddress(cfg.mail.address), the
//    requireFamily address), one crypto.randomUUID() and one deps.now() drawn at the FIRST compose of the call (in that
//    order, as in the old service) and reused by later ones; a private copy of the bytes is kept (the compose registry). Send mode
//    only in the send tool's call.
//  - outbound(d): records the `email` decision (a frozen copy); the last one counts. Only in the send tool's call.
//  - send({message}): internal{gate_mismatch} before any connection unless the call is the send tool's, the daily send
//    cap was asked through quotaAllows('send', …) in THIS call and allowed a submission not yet used (each submission
//    uses one), the bytes equal a SEND-mode message composed in
//    this call and not yet submitted, an `email` decision is recorded, and its recipients equal that message's envelope
//    recipients exactly (same length, order and spelling); then, IMMEDIATELY BEFORE SUBMISSION, the old service's gate
//    decision (decideRecipientsFor, the decision its recipient re-check rested on) is run again over the recorded recipients
//    against the call's policy OBJECT, read at that moment (the facade's very object, so a change to it during the call
//    is seen): unless it answers `send` for exactly those recipients (a valid allowlist holding every one, draft-only
//    off) → internal{gate_mismatch} and nothing is sent (defence in depth: before this step the check sat next to the
//    submission in one function; the operation's own decision is no longer the only one). No storage call, no log line;
//    then the binding's recipe (`smtp`: submitSmtp, the old service's SMTP path, while the IMAP session is open) with the private
//    bytes, its Message-ID and the decision's recipients.
//  - claimOnce('sent-append', key): state.claimOnce('sent-append', key, 604800) for the Message-ID of a message submitted
//    in this call (else internal{gate_mismatch}; a re-claim follows the same rule); releaseOnce('sent-append', key):
//    state.releaseOnce('sent-append', key), valid ONCE per successful claim of that key in this call (else
//    internal{gate_mismatch}, thrown synchronously), returning the state's own promise (so a caller's `.catch` behaves as
//    in the old service).
//  - liveCapabilities(): the manifest's `capabilities(handles)` inside the call (IMAP: the session's cached CAPABILITY, no
//    command), validated (an array of mail capabilities: a frozen copy of the strings) into a fresh Set the connector
//    never sees; what `capabilities` throws meets the sanitizer above.
//  - tool, account (id, label, tags, address, selfAddresses [], the config time zone), caps (the declaration's base
//    capabilities, a fresh Set), policy (a write call: the facade's very object; a read call, which has none: a fresh
//    frozen policy that permits nothing), deadlineAt, signal, budget (shared with the handles), log (ToolLog: one warn
//    line, `gate` lines carrying the old service's decision 'refused'), idempotencyKey null.
//  - Inert for mail: ids.encode and clientId throw internal (no v2 id or client id is emitted in this deploy);
//    snapshotOf() is null and backup() throws internal{backup_failed} (mail has no snapshot route and backs up nothing).
//  - Every member that writes or sends refuses in a read call (internal{read_session}); every member refuses once the
//    call ended (internal{session_closed}).
//
// THE OWNER'S MAIL FILTER. Both entry points hand `fn` the connector mailConnectorFor answers (mail-filter/enforce.ts), the
// only places an operation receives one: the checked connector ITSELF when no filter applies to the account, else the
// filtered connector, under which a caught message or folder does not exist. endMailFilter runs when `fn` has settled and
// before the context and the connector end (the filter's counters, cache row and log line); it never throws.
//
// TEST SEAM: __setMailConnectorsForTest(table) overlays connector manifests by id, for both entry points; inert outside
// test mode (the guarded pattern of src/app.ts and src/gateway/tools.ts, pinned by test/security/source-scan.test.ts).
import type { AppDeps, ServiceContext } from '../core/context';
import type { Logger, LogFields } from '../core/log';
import type { GatewayAccount, GatewayBinding } from '../config/schema';
import type { MailConnector } from '../categories/mail/dto';
import type {
  AccountSummary, AnyConnectorManifest, CallContext, CallPolicy, Checked, ComposedMessage, ComposeRequest, ConnectorHandles,
  ConnectorManifestDecl, Counter, DtoSchema, InternalReason, MailCapability, OutboundDecision, QuotaActionName,
  QuotaRefusalDetail, SafeLogFields, SendRequest, SendOutcome, ToolLog, ToolLogDecision, ToolLogLine, ToolLogReason,
  ToolLogUpstream, WriteTargets,
} from './contract';
import { normalizeAddress } from '../core/address';
import { BridgeError, type ErrorCode, type SafeDetail } from '../core/errors';
import {
  apply, copyGenuineBytes, defineProperty, freeze, hasOwn, hasOwnProperty, isArray, isFiniteNumber, isGenuineUint8Array,
  isSafeInteger, keys, mapGet, mapSet, newMap, newSet, newWeakMap, nullObject, objectPrototype, ownDescriptor, ownNames,
  ownSymbols, protoOf, regExpTest, setAdd, setHas, weakMapGet, weakMapSet,
} from '../core/intrinsics';
import { LIMITS } from '../core/limits';
import { decideRecipientsFor } from '../core/gate';
import { getGatewayConfigFor } from '../config/load';
import {
  MAIL_CAPABILITIES, MAIL_CONNECTOR_OAUTH_CODES, MAIL_ERROR_CODES, MAIL_ERROR_FIELDS, MAIL_LINKED_ERRORS, MAIL_LINKED_HINTED, MailConnectorErrorDto,
} from '../categories/mail/dto';
import { composeMessage } from '../protocols/mime/compose';
import { cacheDeleteFor, cacheGetFor, cachePutFor, LEGACY_ACCOUNT } from './account-state';
import { sessionAccountOf, type SessionAccount } from './accounts';
import { chargeQuota, quotaAllows as quotaAllowsFor } from './quotas';
import { type AccountCachePort, createConnectorHandles, type ConnectorInstance } from './handles';
import { endMailFilter, mailConnectorFor } from './mail-filter/enforce';
import type { MailFilterConnectorId } from './mail-filter/types';
import { CATEGORIES, connectorManifest } from './registry';
import { bindSettings, type BoundChecker, compileManifest, type CompileResult } from './routes';
import { submitSmtp } from './send';
import { withImapSession } from './sessions/imap';
import { createWriteGate, imapSessionScope, type WriteGate } from './session-scope';

// =====================================================================================================================
// The call

export interface MailCallSpec {
  /** The tool (CallContext.tool; log lines). */
  readonly tool: string;
  /** The session the call opens: 'read' (read tools; retried once after a broken connection) or 'write' (mail_update,
   *  mail_draft, mail_send; never retried). */
  readonly kind: 'read' | 'write';
  /** The binding's effective policy the facade resolved (writePolicy()); required for a write call, absent for a read
   *  call (reads never consult policy). */
  readonly policy?: CallPolicy;
  /** S5a: the IMAP account the call acts in; absent = `icloud`. The deps must be that account's own (accountDeps in
   *  ./accounts): a call whose account is not the one its Config stands for is refused before any I/O. */
  readonly account?: string;
}

/** A category operation: it receives the call context and the checked connector and returns the tool's result. */
export type MailOperation<T> = (ctx: CallContext<MailCapability>, conn: Checked<MailConnector>) => Promise<T>;

/** The Sent-copy claim lifetime (the old service's SENT_CLAIM_TTL_SEC, tied by the call-context test to the oracle's). */
export const SENT_CLAIM_TTL_SEC = 604_800;

const internal = (reason: InternalReason): BridgeError => new BridgeError('internal', { reason });
const gateMismatch = (): BridgeError => internal('gate_mismatch');

/**
 * Runs one mail tool call: `fn` with the call context and the checked connector, inside the call's one IMAP session (see
 * the header). Errors of the session layer, of the context and of `fn` propagate unchanged; what a connector throws is
 * sanitized first.
 *
 * S5a: the same call for an account at another provider (`spec.account`, with that account's deps): its session, its binding,
 * its connector, its own address, its quotas and breaker, and the owner's mail filter for ITS id, applied at the same one place.
 */
export async function runMailCall<T>(deps: AppDeps, sctx: ServiceContext, spec: MailCallSpec, fn: MailOperation<T>): Promise<T> {
  const tool = spec.tool;
  const kind = spec.kind;
  if (typeof tool !== 'string' || (kind !== 'read' && kind !== 'write') || typeof fn !== 'function') throw new BridgeError('internal');
  const policy = spec.policy;
  if (kind === 'write' && (typeof policy !== 'object' || policy === null)) throw internal('policy_unavailable');
  const id = spec.account ?? LEGACY_ACCOUNT;
  // One Config is one account: acting in one with another's identity or credential must be impossible, so it is checked here,
  // at the one door, and not left to the callers.
  if ((deps.cfg.account?.id ?? LEGACY_ACCOUNT) !== id) {
    sctx.log.error('internal_error', { cid: sctx.correlationId, tool, reason: 'account_mismatch' });
    throw new BridgeError('internal');
  }
  const account = sessionAccountOf(deps, id);
  if (account === null) {
    // The old service's answer at its point: the session refuses a missing account with a bare `disabled` (a read session
    // checks its deadline first) before any network or storage call; the callback is never reached.
    return withImapSession(deps, sctx, null, kind, async (): Promise<T> => { throw new BridgeError('internal'); });
  }
  const w = wiring(deps, sctx, tool, id);
  return withImapSession(deps, sctx, account, kind, (s) => runAttempt(deps, sctx, { tool, kind, policy, account, w, fn }, s.imap));
}

// =====================================================================================================================
// Wiring (before the session; fails closed with no storage call)

interface Wiring {
  readonly gwAccount: GatewayAccount;
  readonly binding: GatewayBinding;
  readonly manifest: AnyConnectorManifest;
  readonly decl: ConnectorManifestDecl;
  readonly checker: BoundChecker;
  readonly baseCaps: readonly MailCapability[];
  readonly capabilities: (h: ConnectorHandles<unknown>) => unknown;
  readonly create: (h: ConnectorHandles<unknown>) => unknown;
}

/** Declarations compiled once per isolate, per declaration object and public hostname (a failure is kept too). */
const COMPILED = newWeakMap<object, Map<string, CompileResult>>();
const MAX_HOSTNAMES = 4;

function compiledFor(decl: ConnectorManifestDecl, hostname: string): CompileResult {
  let per = weakMapGet(COMPILED, decl);
  if (per === undefined) {
    per = newMap<string, CompileResult>();
    weakMapSet(COMPILED, decl, per);
  }
  const hit = mapGet(per, hostname);
  if (hit !== undefined) return hit;
  if (per.size >= MAX_HOSTNAMES) per.clear();
  const r = compileManifest(decl, hostname);
  mapSet(per, hostname, r);
  return r;
}

const MAIL_CAPABILITY_SET: ReadonlySet<string> = (() => {
  const s = newSet<string>();
  for (const c of MAIL_CAPABILITIES) setAdd(s, c);
  return s;
})();

/** An own data property's value, or ABSENT (no such property, or an accessor, which is never run). */
const ABSENT: unique symbol = Symbol('absent');
function ownData(o: object, key: string): unknown {
  const d = ownDescriptor(o, key);
  return d === undefined || !hasOwn(d, 'value') ? ABSENT : (d.value as unknown);
}

function wiring(deps: AppDeps, sctx: ServiceContext, tool: string, account: string): Wiring {
  const fail = (reason: string, f: LogFields = {}): never => {
    sctx.log.error('internal_error', { cid: sctx.correlationId, tool, reason, ...f });
    throw new BridgeError('internal');
  };
  let gwAccount: GatewayAccount | undefined;
  let binding: GatewayBinding | undefined;
  try {
    gwAccount = getGatewayConfigFor(deps.env, deps.cfg).accounts.find((a) => a.id === account);
    binding = gwAccount?.services.mail;
  } catch {
    gwAccount = undefined;
  }
  if (gwAccount === undefined || binding === undefined) return fail('binding_unavailable');
  const id = binding.connector;
  const manifest = manifestFor(id);
  if (manifest === undefined || typeof manifest !== 'object' || manifest === null) return fail('connector_unavailable', { connector: id });
  const decl = ownData(manifest, 'decl');
  const create = ownData(manifest, 'create');
  const capabilities = ownData(manifest, 'capabilities');
  if (typeof decl !== 'object' || decl === null || typeof create !== 'function' || typeof capabilities !== 'function') {
    return fail('connector_malformed', { connector: id });
  }
  const d = decl as ConnectorManifestDecl;
  if (d.id !== id || d.category !== 'mail') return fail('connector_mismatch', { connector: id });
  let hostname = '';
  try {
    hostname = typeof deps.cfg.hostname === 'string' ? deps.cfg.hostname : '';
  } catch {
    hostname = '';
  }
  const compiled = compiledFor(d, hostname);
  if (!compiled.ok) return fail('checker_unavailable', { connector: id, code: compiled.problems[0]?.code ?? 'declaration_malformed' });
  const bound = bindSettings(compiled.manifest, binding.settings);
  if (!bound.ok) return fail('checker_unavailable', { connector: id, code: bound.problems[0]?.code ?? 'checker_unknown' });
  const baseCaps: MailCapability[] = [];
  for (const c of d.baseCapabilities) {
    if (typeof c !== 'string' || !setHas(MAIL_CAPABILITY_SET, c)) return fail('capabilities_invalid', { connector: id });
    baseCaps.push(c as MailCapability);
  }
  return freeze({
    gwAccount, binding, manifest, decl: d, checker: bound.checker, baseCaps: freeze(baseCaps),
    capabilities: capabilities as Wiring['capabilities'], create: create as Wiring['create'],
  });
}

// ---------------------------------------------------------------------------------------------------------------------
// The test seam (inert outside test mode)

/** Test mode (Vite/Vitest set `import.meta.env.MODE`; the wrangler bundle leaves it undefined). Same check as app.ts. */
function isTestMode(): boolean {
  return (import.meta as { env?: { MODE?: string } }).env?.MODE === 'test';
}

/** Tests only: manifests that take precedence over CONNECTORS, by connector id. */
let connectorsForTest: Readonly<Record<string, AnyConnectorManifest>> | null = null;

/**
 * Test hook: both entry points, runMailCall (iCloud mail) and runRestMailCall (the REST mail accounts), take
 * connector `id`'s manifest from `table` when it has that own key (any other id still comes from CONNECTORS); null
 * restores the registry. Inert outside test mode (it neither sets nor is read), so a deployed Worker always uses the
 * CONNECTORS table. Never call this from src/.
 */
export function __setMailConnectorsForTest(table: Readonly<Record<string, AnyConnectorManifest>> | null): void {
  if (!isTestMode()) return;
  connectorsForTest = table;
}

function manifestFor(id: string): AnyConnectorManifest | undefined {
  const overlay = isTestMode() ? connectorsForTest : null;
  if (overlay !== null && typeof id === 'string' && hasOwnProperty(overlay, id)) return overlay[id];
  return connectorManifest(id);
}

// =====================================================================================================================
// One attempt (one session; a read retry runs a new attempt with a new session)

interface AttemptInput<T> {
  readonly tool: string;
  readonly kind: 'read' | 'write';
  readonly policy: CallPolicy | undefined;
  readonly account: SessionAccount;
  readonly w: Wiring;
  readonly fn: MailOperation<T>;
}

/** The per-account cache methods the handles take (the account-state helpers over the state stub). */
function cachePort(deps: AppDeps): AccountCachePort {
  const state = deps.state;
  return freeze({
    get: (account: string, key: string) => cacheGetFor(state, account, key),
    put: (account: string, key: string, value: string, ttlSec: number) => cachePutFor(state, account, key, value, ttlSec),
    delete: (account: string, key: string) => cacheDeleteFor(state, account, key),
  });
}

/** The call's expansion budget (SEC-59), shared by the context and the handles. */
function expansionBudget(): Counter {
  let left: number = LIMITS.expansionMaxIterations;
  const c = {
    take: freeze((n: number): boolean => {
      if (typeof n !== 'number' || !isSafeInteger(n) || n < 0 || n > left) return false;
      left -= n;
      return true;
    }),
  };
  defineProperty(c, 'remaining', { enumerable: true, get: freeze((): number => left) });
  return freeze(c) as unknown as Counter;
}

async function runAttempt<T>(deps: AppDeps, sctx: ServiceContext, a: AttemptInput<T>, session: Parameters<typeof imapSessionScope>[0]): Promise<T> {
  const writes = createWriteGate();
  const scope = imapSessionScope(session, a.kind, writes);
  const budget = expansionBudget();
  const address = mailAddress(deps);
  const sink: ConnectorLogSink = { log: sctx.log, correlationId: sctx.correlationId, tool: a.tool };
  const errors = connectorErrors(sink, a.w.decl, scope.coreError);
  let instance: ConnectorInstance<unknown> | null = null;
  let conn: CheckedMailConnector | null = null;
  let context: ContextHandle | null = null;
  try {
    instance = createConnectorHandles<unknown>({
      decl: a.w.decl,
      checker: a.w.checker,
      account: { id: a.account.id, address, selfAddresses: [], timeZone: deps.cfg.timeZone },
      writable: a.account.writable === true,
      callKind: a.kind,
      settings: a.w.binding.settings,
      transports: {},
      imap: scope.opener,
      cache: cachePort(deps),
      log: sctx.log,
      correlationId: sctx.correlationId,
      now: () => Date.now(),
      deadlineAt: sctx.deadlineAt,
      signal: sctx.signal,
      budget,
    });
    const handles = instance.handles;
    let made: unknown;
    try {
      made = apply(a.w.create, a.w.manifest, [handles]);
    } catch (e) {
      throw errors.sanitize(e, 'create');
    }
    conn = checkedMailConnector({
      connector: made, methods: CATEGORIES.mail.connectorMethods, decl: a.w.decl, kind: a.kind, baseCapabilities: a.w.baseCaps,
      ...sink, coreError: scope.coreError, writes,
    });
    context = callContext(deps, sctx, icloudContextInput(deps, sctx, a), { handles, budget, address, errors, registry: newRegistry() });
    const given = mailConnectorFor(conn.conn, deps.mailFilter, {
      account: a.account.id, connector: a.w.decl.id as MailFilterConnectorId, tool: a.tool, sctx, log: sctx.log,
      labels: a.w.baseCaps.includes('mail.containers.labels'), requestsPerCall: a.w.decl.limits.requestsPerCall,
    });
    try {
      return await a.fn(context.ctx, given);
    } finally {
      const ending = endMailFilter(given);
      if (ending !== undefined) await ending;
    }
  } finally {
    context?.end();
    conn?.end();
    instance?.end();
    scope.end();
  }
}

/** The requireFamily address: the mail address of the call's Config (S5a: the account's own), normalized (null when there is
 *  none). */
function mailAddress(deps: AppDeps): string | null {
  const mail = deps.cfg.mail;
  return mail === null ? null : normalizeAddress(mail.address);
}

// =====================================================================================================================
// Connector errors (rule 4)

/** The detail rules for an error the CORE session raised (keptErrorDetail); a connector's own error is held to the closed
 *  connector vocabulary instead (dto.ts MAIL_CONNECTOR_ERRORS, through MailConnectorErrorDto). */
const DETAIL_REASON = /^[a-z][a-z0-9_]{0,40}$/;
const RETRY_AFTER_MAX_SEC = 3600;
const ERROR_CODE_SET: ReadonlySet<string> = (() => {
  const s = newSet<string>();
  for (const c of MAIL_ERROR_CODES) setAdd(s, c);
  return s;
})();
const ERROR_FIELD_SET: ReadonlySet<string> = (() => {
  const s = newSet<string>();
  for (const f of MAIL_ERROR_FIELDS) setAdd(s, f);
  return s;
})();
const OAUTH_ONLY_CODES: ReadonlySet<string> = (() => {
  const s = newSet<string>();
  for (const c of MAIL_CONNECTOR_OAUTH_CODES) setAdd(s, c);
  return s;
})();

/**
 * The detail fields a CORE error keeps (each read as an own DATA property; an accessor is never run), in the existing
 * rendering order: `field` in MAIL_ERROR_FIELDS, `reason` /^[a-z][a-z0-9_]{0,40}$/, `limit` an integer
 * 0..LIMITS.backupMaxTotalBytes, `retryAfterSec` an integer 1..3600. No hint: the session never attaches one. Never throws.
 */
export function keptErrorDetail(d: unknown): SafeDetail {
  const out: SafeDetail = {};
  try {
    if (typeof d !== 'object' || d === null || isArray(d)) return out;
    const proto = protoOf(d) as object | null;
    if (proto !== objectPrototype && proto !== null) return out;
    const field = ownData(d, 'field');
    if (typeof field === 'string' && setHas(ERROR_FIELD_SET, field)) out.field = field;
    const reason = ownData(d, 'reason');
    if (typeof reason === 'string' && regExpTest(DETAIL_REASON, reason)) out.reason = reason;
    const limit = ownData(d, 'limit');
    if (typeof limit === 'number' && isSafeInteger(limit) && limit >= 0 && limit <= LIMITS.backupMaxTotalBytes) out.limit = limit;
    const retry = ownData(d, 'retryAfterSec');
    if (typeof retry === 'number' && isSafeInteger(retry) && retry >= 1 && retry <= RETRY_AFTER_MAX_SEC) out.retryAfterSec = retry;
  } catch {
    // A detail that cannot be read keeps nothing.
  }
  return out;
}

/**
 * True unless `e` is a BridgeError whose detail the closed rules would change: every own property of its detail is one
 * keptErrorDetail keeps, with the same value. A value that is not a BridgeError (a core TypeError, say) carries no detail.
 * Every error the session layer raises in a connector call meets the rules (closed snake_case reasons, the fields
 * `folder` and `moveTo`, no hint, no ids), so for them this is always true and they pass through as the same object.
 */
function withinDetailRules(e: unknown): boolean {
  if (typeof e !== 'object' || e === null || protoOf(e) !== BridgeError.prototype) return true;
  const d = ownData(e, 'detail');
  if (typeof d !== 'object' || d === null) return false;
  const kept = keptErrorDetail(d) as Record<string, unknown>;
  const names = ownNames(d);
  if (names.length !== keys(kept).length) return false;
  for (let i = 0; i < names.length; i++) {
    const k = names[i] as string;
    if (!hasOwn(kept, k) || kept[k] !== ownData(d, k)) return false;
  }
  return true;
}

const ERROR_PROTOTYPE: object | null = protoOf(BridgeError.prototype) as object | null;
const MAX_KIND_HOPS = 8;

/** A closed token for the kind of a thrown value (log lines never carry a name the connector chose): 'bridge_error' for
 *  a value whose prototype is exactly BridgeError.prototype, 'error' for one whose prototype chain holds Error.prototype,
 *  'other' otherwise. Prototypes only; never throws. */
export function thrownKind(e: unknown): 'bridge_error' | 'error' | 'other' {
  try {
    if ((typeof e !== 'object' && typeof e !== 'function') || e === null) return 'other';
    let at = protoOf(e) as object | null;
    if (at === BridgeError.prototype) return 'bridge_error';
    for (let hops = 0; hops < MAX_KIND_HOPS && at !== null; hops++) {
      if (at === ERROR_PROTOTYPE) return 'error';
      at = protoOf(at) as object | null;
    }
    return 'other';
  } catch {
    return 'other';
  }
}

/** The OAuth provider a connector declaration authenticates with (auth {kind: 'oauth2', provider}), read through own data
 *  properties; null for any other declaration (password, custom, malformed). Decides the OAuth-only codes and the linked
 *  reasons and hints the connector may raise. */
function oauthProviderOf(decl: unknown): 'microsoft' | 'google' | null {
  try {
    if (typeof decl !== 'object' || decl === null) return null;
    const auth = ownData(decl, 'auth');
    if (typeof auth !== 'object' || auth === null || ownData(auth, 'kind') !== 'oauth2') return null;
    const p = ownData(auth, 'provider');
    return p === 'microsoft' || p === 'google' ? p : null;
  } catch {
    return null;
  }
}

/**
 * The part of the connector error vocabulary that depends on the declaration, applied to a thrown error and to update's
 * firstFatal alike (both already within MailConnectorErrorDto): an OAuth-only code only for an OAuth declaration; a
 * (code, reason) pair that is a linked provider's (MAIL_LINKED_ERRORS) only for a declaration of THAT provider, with no
 * hint or exactly that pair's hint; any other error carries no hint. Never throws.
 */
function entitled(provider: 'microsoft' | 'google' | null, code: unknown, detail: unknown): boolean {
  try {
    if (typeof code !== 'string' || typeof detail !== 'object' || detail === null) return false;
    if (provider === null && setHas(OAUTH_ONLY_CODES, code)) return false;
    const reason = ownData(detail, 'reason');
    const hint = ownData(detail, 'hint');
    if (hint !== ABSENT && hint !== undefined && typeof hint !== 'string') return false;
    const hinted = typeof hint === 'string';
    let mine: string | null | undefined;
    let others = false;
    for (const p of ['microsoft', 'google'] as const) {
      const list = MAIL_LINKED_ERRORS[p];
      for (let i = 0; i < list.length; i++) {
        const x = list[i]!;
        if (x.code !== code || x.reason !== reason) continue;
        if (p === provider) mine = x.hint;
        else others = true;
      }
    }
    if (mine !== undefined) return !hinted || hint === mine;
    if (others) return false;
    if (!hinted) return true;
    // S2: a hint on a pair every declaration may raise bare, only for the provider it is listed for (MAIL_LINKED_HINTED).
    if (provider === null) return false;
    const listed = MAIL_LINKED_HINTED[provider];
    for (let i = 0; i < listed.length; i++) {
      const x = listed[i]!;
      if (x.code === code && x.reason === reason && x.hint === hint) return true;
    }
    return false;
  } catch {
    return false;
  }
}

/** Where the checked connector and the sanitizer write their lines. */
export interface ConnectorLogSink {
  /** The call's logger (ServiceContext.log). */
  readonly log: Logger;
  /** The call's correlation id (every line's `cid`). */
  readonly correlationId: string;
  /** The tool (every line's `tool`). */
  readonly tool: string;
}

interface ConnectorErrors {
  /** What the category receives for a value thrown by connector code (`method`: the method, 'create' or 'capabilities'). */
  sanitize(e: unknown, method: string): unknown;
  /** The connector_output_invalid outcome, after its one log line. */
  invalidOutput(method: string, issue: unknown): BridgeError;
  /** True when the connector's declaration entitles it to this (code, detail) (see `entitled`) and, D6a, the detail's
   *  `field` (if any) is one `method` may name (see errorFieldRules). */
  entitled(code: unknown, detail: unknown, method: string): boolean;
}

/** D6a: the declaration's per-method error fields (ConnectorManifestDecl.errorFields), as the checked connector applies
 *  them: null (none declared: every method is held to the category's vocabulary only, as before D6a), a map from method
 *  to its fields (a method without an entry: as before D6a), or REFUSE_FIELDS (a malformed declaration: no error of any
 *  method may name a field; unreachable for a declaration defineConnector accepted). */
const REFUSE_FIELDS: unique symbol = Symbol('refuse_fields');
type ErrorFieldRules = Map<string, ReadonlySet<string>> | null | typeof REFUSE_FIELDS;
const MAX_ERROR_FIELD_METHODS = 64;
const MAX_ERROR_FIELDS = 64;
/** Read once per declaration object (a declaration is frozen data). */
const FIELD_RULES_OF = newWeakMap<object, ErrorFieldRules>();

/** The per-method error fields of a declaration, read through own data properties only (no accessor is run). Never throws. */
function errorFieldRules(decl: unknown): ErrorFieldRules {
  try {
    if (typeof decl !== 'object' || decl === null) return null;
    const hit = weakMapGet(FIELD_RULES_OF, decl);
    if (hit !== undefined) return hit;
    const rules = readErrorFieldRules(decl);
    weakMapSet(FIELD_RULES_OF, decl, rules);
    return rules;
  } catch {
    return REFUSE_FIELDS;
  }
}

function readErrorFieldRules(decl: object): ErrorFieldRules {
  const spec = ownData(decl, 'errorFields');
  if (spec === ABSENT || spec === undefined) return null;
  if (typeof spec !== 'object' || spec === null || isArray(spec) || ownSymbols(spec).length > 0) return REFUSE_FIELDS;
  const proto = protoOf(spec) as object | null;
  if (proto !== objectPrototype && proto !== null) return REFUSE_FIELDS;
  const methods = ownNames(spec);
  if (methods.length > MAX_ERROR_FIELD_METHODS) return REFUSE_FIELDS;
  const out = newMap<string, ReadonlySet<string>>();
  for (let i = 0; i < methods.length; i++) {
    const m = methods[i] as string;
    const list = stringList(ownData(spec, m), MAX_ERROR_FIELDS);
    if (list === null) return REFUSE_FIELDS;
    const s = newSet<string>();
    for (let j = 0; j < list.length; j++) setAdd(s, list[j] as string);
    mapSet(out, m, freeze(s));
  }
  return out;
}

/** True when an error of `method` may name `field` under `rules`. Never throws. */
function fieldAllowed(rules: ErrorFieldRules, method: string, field: string): boolean {
  if (rules === null) return true;
  if (rules === REFUSE_FIELDS) return false;
  const allowed = mapGet(rules, method);
  return allowed === undefined || setHas(allowed, field);
}

/** The `field` of an error detail, read as an own data property (undefined when absent or not a string). */
function detailField(detail: unknown): string | undefined {
  if (typeof detail !== 'object' || detail === null) return undefined;
  const f = ownData(detail, 'field');
  return typeof f === 'string' ? f : undefined;
}

const PATH_KEY = /^[A-Za-z][A-Za-z0-9]{0,39}$/;
const ISSUE_CODE = /^[a-z][a-z_]{0,31}$/;
const MAX_PATH_SEGMENTS = 12;

/** `$`, then `.key` / `.index` per segment of a zod issue path: declared keys and indices only (else `*`), never a value. */
export function issuePath(path: unknown): string {
  let out = '$';
  try {
    if (!isArray(path)) return out;
    const n = path.length < MAX_PATH_SEGMENTS ? path.length : MAX_PATH_SEGMENTS;
    for (let i = 0; i < n; i++) {
      const k: unknown = path[i];
      if (typeof k === 'number' && isSafeInteger(k) && k >= 0) out += `.${k}`;
      else if (typeof k === 'string' && regExpTest(PATH_KEY, k)) out += `.${k}`;
      else out += '.*';
    }
    if (path.length > n) out += '.+';
  } catch {
    // keep what was built
  }
  return out;
}

/** A connector's own error as MailConnectorErrorDto parsed it, rebuilt with its detail fields in the existing order. */
function rebuiltConnectorError(code: string, d: Readonly<Record<string, unknown>>): BridgeError {
  const detail: SafeDetail = {};
  if (typeof d.field === 'string') detail.field = d.field;
  if (typeof d.reason === 'string') detail.reason = d.reason;
  if (typeof d.limit === 'number') detail.limit = d.limit;
  if (typeof d.retryAfterSec === 'number') detail.retryAfterSec = d.retryAfterSec;
  if (typeof d.hint === 'string') detail.hint = d.hint;
  return new BridgeError(code as ErrorCode, detail);
}

/** What a connector error vocabulary's safeParse answers (MailConnectorErrorDto, CalendarConnectorErrorDto): on success
 *  a fresh {code, detail}. */
type ParsedConnectorError =
  | { readonly success: true; readonly data: { readonly code: string; readonly detail: Readonly<Record<string, unknown>> } }
  | { readonly success: false };

/**
 * The sanitizer and the invalid-output outcome of one connector in one call. `decl`: the connector's declaration (its
 * `id` names it in log lines; its `auth` decides what it is entitled to); `coreError`: the session scope's hook telling
 * an error the core raised in this call (by identity) from a connector's value; `coreDetailRules`: the detail rules such
 * an error must meet to pass as the same object (default withinDetailRules; a linked call: linkedCoreDetailRules);
 * `errorDto`: the closed connector error vocabulary a connector's own error is parsed with (default MailConnectorErrorDto;
 * a calendar call: CalendarConnectorErrorDto).
 */
function connectorErrors(sink: ConnectorLogSink, decl: ConnectorManifestDecl, coreError: (e: unknown) => unknown,
  coreDetailRules: (e: unknown) => boolean = withinDetailRules, errorDto: DtoSchema = MailConnectorErrorDto): ConnectorErrors {
  const cid = sink.correlationId;
  const log: Logger = sink.log;
  const tool = sink.tool;
  const connector = decl.id;
  const provider = oauthProviderOf(decl);
  const fieldRules = errorFieldRules(decl);
  const foreign = (e: unknown, method: string, code?: unknown): BridgeError => {
    const f: LogFields = { cid, connector, tool, method, reason: 'connector_error', errName: thrownKind(e) };
    if (typeof code === 'string' && setHas(ERROR_CODE_SET, code)) f.code = code;
    log.error('internal_error', f);
    return new BridgeError('internal');
  };
  return freeze({
    sanitize(e: unknown, method: string): unknown {
      try {
        const core = coreError(e);
        if (core !== undefined) {
          if (core !== e) log.error('internal_error', { cid, connector, tool, method, reason: 'core_error_altered' });
          if (coreDetailRules(core)) return core;
          // A core error whose detail the closed rules would change can only carry a value the connector chose (the
          // session's resolveFolder echoes the `field` it is given): only the well-formed fields are kept.
          log.error('internal_error', { cid, connector, tool, method, reason: 'core_error_detail_dropped' });
          return new BridgeError(ownData(core as object, 'code') as ErrorCode, keptErrorDetail(ownData(core as object, 'detail')));
        }
        if (typeof e !== 'object' || e === null || protoOf(e) !== BridgeError.prototype) return foreign(e, method);
        const code = ownData(e, 'code');
        const detail = ownData(e, 'detail');
        if (detail === ABSENT || typeof code !== 'string') return foreign(e, method);
        // The closed connector vocabulary (the very shape of update's firstFatal), then the declaration's entitlement.
        const r = errorDto.safeParse({ code, detail }) as ParsedConnectorError;
        if (r.success !== true || !entitled(provider, r.data.code, r.data.detail)) return foreign(e, method, code);
        // D6a: a field the method may not name (ConnectorManifestDecl.errorFields) is outside the vocabulary too.
        const field = detailField(r.data.detail);
        if (field !== undefined && !fieldAllowed(fieldRules, method, field)) return foreign(e, method, code);
        return rebuiltConnectorError(r.data.code, r.data.detail as Readonly<Record<string, unknown>>);
      } catch {
        return foreign(e, method);
      }
    },
    invalidOutput(method: string, issue: unknown): BridgeError {
      let route = '$';
      let code: string | undefined;
      try {
        if (typeof issue === 'object' && issue !== null) {
          route = issuePath((issue as { path?: unknown }).path);
          const c: unknown = (issue as { code?: unknown }).code;
          if (typeof c === 'string' && regExpTest(ISSUE_CODE, c)) code = c;
        }
      } catch {
        route = '$';
      }
      log.error('upstream', { cid, connector, tool, method, route, ...(code !== undefined ? { code } : {}), reason: 'connector_output_invalid' });
      return new BridgeError('upstream_unavailable', { reason: 'connector_output_invalid' });
    },
    entitled: (code: unknown, detail: unknown, method: string): boolean => {
      if (!entitled(provider, code, detail)) return false;
      try {
        const field = detailField(detail);
        return field === undefined || fieldAllowed(fieldRules, method, field);
      } catch {
        return false;
      }
    },
  });
}

/** Parses a connector result with its schema; the category only ever receives the parse output. */
function parseOutput(schema: DtoSchema, raw: unknown, method: string, errors: ConnectorErrors): unknown {
  let r: ReturnType<DtoSchema['safeParse']> | null;
  try {
    r = schema.safeParse(raw);
  } catch {
    r = null;
  }
  if (r !== null && r.success === true) return r.data;
  throw errors.invalidOutput(method, r === null ? null : r.error.issues[0]);
}

// =====================================================================================================================
// The checked connector (rule 3)

/** A checked connector and the end of its life (every method refuses with internal{session_closed} once ended). */
export interface CheckedMailConnector {
  readonly conn: Checked<MailConnector>;
  end(): void;
}

/**
 * What checkedMailConnector builds a checked connector from (all of it core data; nothing here is the connector's).
 */
export interface CheckedMailConnectorInput extends ConnectorLogSink {
  /** What the connector manifest's create(handles) returned: an object (or function) carrying the table's methods, own
   *  or inherited (a class instance's), read from descriptors only. */
  readonly connector: unknown;
  /** The category's method table: module.connectorMethods (for mail CATEGORIES.mail.connectorMethods, module.ts
   *  MAIL_CONNECTOR_METHODS), per method its `op` ('read' or a write op), `output` schema, `optional` flag and the
   *  capability it `requires`. Read once per table object through own data properties. */
  readonly methods: object;
  /** The connector's declaration (the very object of its manifest): `id` names it in log lines; `auth` decides the
   *  OAuth-only codes and the linked reasons and hints it may raise. */
  readonly decl: ConnectorManifestDecl;
  /** The call's kind: a write-op method in a 'read' call is refused (internal{read_session}). */
  readonly kind: 'read' | 'write';
  /** The binding's base capabilities (the declaration's, validated): a method whose `requires` is not among them →
   *  unsupported{capability_missing}. Each must be in the capability vocabulary below, else internal. */
  readonly baseCapabilities: readonly string[];
  /** The closed capability vocabulary of the category being checked (its module's `capabilities`: for the calendar
   *  CATEGORIES.calendar.capabilities). Absent: the mail vocabulary (MAIL_CAPABILITIES), what every mail call uses. A
   *  value that is not a genuine array of strings → internal. */
  readonly capabilityVocabulary?: readonly string[];
  /** The closed connector error vocabulary of the category being checked: the schema the sanitizer parses an error the
   *  connector threw with ({code, detail}; for the calendar src/categories/calendar/dto.ts CalendarConnectorErrorDto).
   *  Absent: MailConnectorErrorDto, what every mail call uses. */
  readonly errorDto?: DtoSchema;
  /** The session scope's coreError (scope.coreError): an error the core raised in this call passes by identity. Without
   *  a session, `() => undefined`. */
  readonly coreError: (e: unknown) => unknown;
  /** The write gate the session scope consults (the gate given to imapSessionScope, or scope.writes): entered while a
   *  write-op method runs, left once its promise settled. */
  readonly writes: WriteGate;
  /** The detail rules an error coreError vouched for must meet to pass as the same object. Absent: withinDetailRules (no
   *  hint; the iCloud path and the test kit's IMAP mode). A linked call passes linkedCoreDetailRules (a vouched hint of
   *  the token vault may stay; see "Linked mail calls"). */
  readonly coreDetailRules?: (e: unknown) => boolean;
  /** S2: called (synchronously, a plain function) with every thread reference the connector's `threadRef` returned, as
   *  the method table's schema parsed it (a string; null is not recorded), before the category receives it. A REST call
   *  records them for the draft inspector and the gmail-send recipe. Absent: nothing is recorded (iCloud, the kit). */
  readonly onThreadRef?: (ref: string) => void;
}

interface MethodRow {
  readonly op: string;
  readonly output: DtoSchema;
  readonly optional: boolean;
  readonly requires: string | undefined;
}

/** Method tables read so far (a module's table is frozen data: read once per table object). */
const ROWS_OF = newWeakMap<object, readonly (readonly [string, MethodRow])[]>();

/** The rows of a method table, from own data properties only; a malformed table → internal. */
function methodRows(table: object): readonly (readonly [string, MethodRow])[] {
  if (typeof table !== 'object' || table === null) throw new BridgeError('internal');
  const hit = weakMapGet(ROWS_OF, table);
  if (hit !== undefined) return hit;
  const rows: (readonly [string, MethodRow])[] = [];
  for (const m of keys(table)) {
    const row = ownData(table, m);
    if (typeof row !== 'object' || row === null) throw new BridgeError('internal');
    const op = ownData(row, 'op');
    const output = ownData(row, 'output');
    const requires = ownData(row, 'requires');
    if (typeof op !== 'string' || typeof output !== 'object' || output === null || typeof (output as DtoSchema).safeParse !== 'function') {
      throw new BridgeError('internal');
    }
    rows.push(freeze([m, freeze({
      op, output: output as DtoSchema, optional: ownData(row, 'optional') === true,
      requires: typeof requires === 'string' ? requires : undefined,
    })] as const));
  }
  const out = freeze(rows);
  weakMapSet(ROWS_OF, table, out);
  return out;
}

const MALFORMED: unique symbol = Symbol('malformed');
const MAX_PROTO_HOPS = 8;

/** A method of the connector object, own or inherited (a class instance's), read from descriptors only: the function,
 *  undefined when it has none, or MALFORMED (an accessor, or a value that is not a function). */
function methodOf(o: object, name: string): ((...args: unknown[]) => unknown) | undefined | typeof MALFORMED {
  let at: object | null = o;
  for (let hops = 0; hops < MAX_PROTO_HOPS && at !== null && at !== objectPrototype; hops++) {
    const d = ownDescriptor(at, name);
    if (d !== undefined) {
      if (!hasOwn(d, 'value')) return MALFORMED;
      if (d.value === undefined) return undefined;
      return typeof d.value === 'function' ? (d.value as (...args: unknown[]) => unknown) : MALFORMED;
    }
    at = protoOf(at) as object | null;
  }
  return undefined;
}

const ARRAY_PROTOTYPE: object = protoOf([]) as object;
const MAX_ARG_DEPTH = 8;
const MAX_ARG_KEYS = 64;
const MAX_ARG_ELEMENTS = 10_000;
const MAX_ARGS = 4;
const argRefused = (): never => { throw new BridgeError('internal'); };

/**
 * A frozen plain-data copy of an argument the category passes to a connector: primitives by value (a non-finite number,
 * a function, symbol or bigint is refused), a genuine byte array copied, an array (genuine, dense) and a plain or
 * null-prototype object (own enumerable data properties; an own property holding undefined is omitted) copied and
 * frozen, keeping its kind of prototype. Anything else (an accessor, a class instance, a symbol key, a cycle, more than
 * 8 levels) → internal: the category passes plain data only.
 */
export function frozenArgument(v: unknown, depth = 0): unknown {
  if (v === undefined || v === null || typeof v === 'string' || typeof v === 'boolean') return v;
  if (typeof v === 'number') return isFiniteNumber(v) ? v : argRefused();
  if (typeof v !== 'object' || depth >= MAX_ARG_DEPTH) return argRefused();
  if (isGenuineUint8Array(v)) return copyGenuineBytes(v) ?? argRefused();
  if (ownSymbols(v).length > 0) return argRefused();
  if (isArray(v)) {
    if (protoOf(v) !== ARRAY_PROTOTYPE) return argRefused();
    const n = ownData(v, 'length');
    if (typeof n !== 'number' || n > MAX_ARG_ELEMENTS || ownNames(v).length !== n + 1) return argRefused();
    const out: unknown[] = [];
    for (let i = 0; i < n; i++) {
      const x = ownData(v, `${i}`);
      if (x === ABSENT || x === undefined) return argRefused();
      defineProperty(out, i, { value: frozenArgument(x, depth + 1), enumerable: true, writable: true, configurable: true });
    }
    return freeze(out);
  }
  const proto = protoOf(v) as object | null;
  if (proto !== objectPrototype && proto !== null) return argRefused();
  const names = ownNames(v);
  if (names.length > MAX_ARG_KEYS) return argRefused();
  const out: Record<string, unknown> = proto === null ? nullObject() : {};
  for (let i = 0; i < names.length; i++) {
    const k = names[i] as string;
    const d = ownDescriptor(v, k);
    if (d === undefined || !hasOwn(d, 'value')) return argRefused();
    if (d.enumerable !== true || d.value === undefined) continue;
    defineProperty(out, k, { value: frozenArgument(d.value, depth + 1), enumerable: true, writable: true, configurable: true });
  }
  return freeze(out);
}

const MAX_VOCABULARY = 64;

/** A category's capability vocabulary (CheckedMailConnectorInput.capabilityVocabulary) as a fresh set: a genuine array of
 *  at most 64 strings, read through own data elements; anything else → internal. */
function capabilitySetOf(list: unknown): ReadonlySet<string> {
  const names = stringList(list, MAX_VOCABULARY);
  if (names === null) throw new BridgeError('internal');
  const s = newSet<string>();
  for (const c of names) setAdd(s, c);
  return s;
}

/** update's first fatal error in a parsed result (an own `firstFatal` that is an object), or null. */
function firstFatalOf(parsed: unknown): object | null {
  if (typeof parsed !== 'object' || parsed === null || isArray(parsed)) return null;
  const f = ownData(parsed, 'firstFatal');
  return typeof f === 'object' && f !== null ? f : null;
}

/**
 * The checked connector (see the header, rule 3): exactly what runMailCall gives a category operation, built from
 * explicit inputs, so the test kit runs a connector through the very same wrapper. Arguments are copied into frozen plain
 * data; results are parsed by the table's schemas (and update's firstFatal held to what the declaration entitles the
 * connector to); thrown values are sanitized; methods outside the table are unreachable; a write-op method holds the
 * write gate open until its promise settles. Throws (after one log line) when the connector is not an object or lacks a
 * required method; internal when the table, the capabilities or the gate are malformed.
 */
export function checkedMailConnector(input: CheckedMailConnectorInput): CheckedMailConnector {
  const made = input.connector;
  const kind = input.kind;
  const writes = input.writes;
  if (kind !== 'read' && kind !== 'write') throw new BridgeError('internal');
  if (typeof writes !== 'object' || writes === null || typeof writes.enter !== 'function') throw new BridgeError('internal');
  const enter = writes.enter;
  const onThreadRef = typeof input.onThreadRef === 'function' ? input.onThreadRef : undefined;
  const rows = methodRows(input.methods);
  const caps = newSet<string>();
  const baseCaps = input.baseCapabilities;
  const vocabulary = input.capabilityVocabulary === undefined ? MAIL_CAPABILITY_SET : capabilitySetOf(input.capabilityVocabulary);
  if (!isArray(baseCaps)) throw new BridgeError('internal');
  for (const c of baseCaps) {
    if (typeof c !== 'string' || !setHas(vocabulary, c)) throw new BridgeError('internal');
    setAdd(caps, c);
  }
  const errors = connectorErrors({ log: input.log, correlationId: input.correlationId, tool: input.tool }, input.decl, input.coreError, input.coreDetailRules,
    input.errorDto);
  if ((typeof made !== 'object' && typeof made !== 'function') || made === null) throw errors.invalidOutput('create', { path: [], code: 'invalid_type' });
  const target = made as object;
  let ended = false;
  const out = nullObject<Record<string, unknown>>();
  for (const [name, row] of rows) {
    let fn: ReturnType<typeof methodOf>;
    try {
      fn = methodOf(target, name);
    } catch {
      fn = MALFORMED;
    }
    if (fn === MALFORMED || (fn === undefined && !row.optional)) {
      // A connector without one of its required methods (or with an accessor in place of one) is not usable at all.
      throw errors.invalidOutput('create', { path: [name], code: 'custom' });
    }
    if (fn === undefined) continue;
    const method = fn;
    defineProperty(out, name, {
      enumerable: true,
      value: freeze(async (...args: unknown[]): Promise<unknown> => {
        if (ended) throw internal('session_closed');
        const writing = row.op !== 'read';
        if (writing && kind === 'read') throw internal('read_session');
        if (row.requires !== undefined && !setHas(caps, row.requires)) throw new BridgeError('unsupported', { reason: 'capability_missing' });
        if (args.length > MAX_ARGS) throw new BridgeError('internal');
        const frozen: unknown[] = [];
        for (let i = 0; i < args.length; i++) frozen.push(frozenArgument(args[i]));
        let raw: unknown;
        // A write-op method holds the write gate open from its start until its promise has SETTLED (the `await`), never
        // less: the session refuses a write session, and the write commands of one handed out, while the gate is closed.
        const leave = writing ? (apply(enter, writes, []) as () => void) : null;
        try {
          raw = await apply(method, target, frozen);
        } catch (e) {
          throw errors.sanitize(e, name);
        } finally {
          if (leave !== null) leave();
        }
        const parsed = parseOutput(row.output, raw, name, errors);
        // update's first fatal error: the vocabulary held by the schema, then what the declaration entitles it to.
        const fatal = firstFatalOf(parsed);
        if (fatal !== null && !errors.entitled(ownData(fatal, 'code'), ownData(fatal, 'detail'), name)) {
          throw errors.invalidOutput(name, { path: ['firstFatal'], code: 'custom' });
        }
        if (onThreadRef !== undefined && name === 'threadRef' && typeof parsed === 'string') onThreadRef(parsed);
        return parsed;
      }),
    });
  }
  return freeze({
    conn: freeze(out) as unknown as Checked<MailConnector>,
    end: freeze((): void => { ended = true; }),
  });
}

// =====================================================================================================================
// The context

interface ContextHandle {
  readonly ctx: CallContext<MailCapability>;
  end(): void;
}

interface ContextParts {
  readonly handles: ConnectorHandles<unknown>;
  readonly budget: Counter;
  readonly address: string | null;
  readonly errors: ConnectorErrors;
  /** The call's registry (composed messages, thread references), shared with the call state the handles read (S2). */
  readonly registry: CallRegistry;
}

/** A composed message as the registry keeps it: the core's private copy of the bytes. */
interface Composed {
  readonly mode: 'send' | 'draft';
  readonly bytes: Uint8Array;
  readonly messageIdHeader: string;
  readonly from: string;
  readonly envelopeRecipients: readonly string[];
}

/**
 * S2: what one call records while it runs, read by the context (send) and, for a REST call, by the call state the
 * handles hand the write inspectors: every message ctx.compose produced (private copies) and every thread reference the
 * checked connector's `threadRef` returned. Core only; one per call (per attempt for iCloud).
 */
interface CallRegistry {
  readonly composed: Composed[];
  readonly threads: string[];
  /** S2 (finding C-4): the destinations (container LocalIds) the category recorded through ctx.recordWriteTargets. */
  readonly resolved: string[];
  /** S2 (finding C-4): the message LocalIds the category recorded through ctx.recordWriteTargets. */
  readonly targets: string[];
}

function newRegistry(): CallRegistry {
  return { composed: [], threads: [], resolved: [], targets: [] };
}

/** Most write-target messages one call records (two update-sized batches) and most destinations. */
const MAX_WRITE_TARGETS = 2 * LIMITS.mailUpdateMaxIds;
const MAX_WRITE_DESTINATIONS = 8;

/**
 * What the context is built from (S2: the iCloud attempt and the REST call both describe themselves this way, so the
 * context is one function for both). `submit` runs the binding's send recipe with the core's private copy of the
 * message, the recorded recipients and the thread reference the send was asked for (already checked by `threadRefOk`).
 */
interface ContextInput {
  readonly tool: string;
  readonly kind: 'read' | 'write';
  readonly policy: CallPolicy | undefined;
  /** The account the quotas are charged to (bare keys for `icloud`). */
  readonly accountId: string;
  readonly label: string;
  readonly tags: readonly string[];
  readonly baseCaps: readonly MailCapability[];
  readonly manifest: AnyConnectorManifest;
  readonly capabilities: (h: ConnectorHandles<unknown>) => unknown;
  /** The recipe `submit` runs, or null when the declaration's recipe is not the one this entry point submits with
   *  (then send is internal, at the point the iCloud path has always refused it). */
  readonly recipe: 'smtp' | 'graph-sendmail' | 'gmail-send' | null;
  /** A send request's `threadRef` (an own data property: ABSENT, undefined, null or a value) is acceptable. */
  readonly threadRefOk: (v: unknown) => boolean;
  readonly submit: (s: { readonly entry: Composed; readonly message: Uint8Array; readonly recipients: readonly string[]; readonly threadRef: string | null }) => Promise<SendOutcome>;
  /** S2 (finding C-1): true when the recipe submits the message's HEADERS as its recipients (graph-sendmail, gmail-send):
   *  a send-mode message then keeps its Bcc header (compose.ts sendBccHeader). False for SMTP (iCloud), whose envelope
   *  carries Bcc: the send-mode bytes stay exactly what they always were. */
  readonly sendBccHeader: boolean;
}

const QUOTA_ACTION_SET: ReadonlySet<string> = (() => {
  const s = newSet<string>();
  for (const q of CATEGORIES.mail.quotaActions) setAdd(s, q.name);
  return s;
})();
const TOOL_LOG_CODES: ReadonlySet<string> = (() => {
  const s = newSet<string>();
  for (const c of ['gate', 'quota', 'upstream', 'source']) setAdd(s, c);
  return s;
})();

// ----- D6a: the category log interface (contract ToolLog), shared by the mail, calendar and contacts call contexts -----

/** The closed `upstream` values of a ToolLog line (contract ToolLogUpstream). */
export const TOOL_LOG_UPSTREAMS = freeze(['imap', 'smtp', 'caldav', 'carddav', 'graph', 'gmail'] as const satisfies readonly ToolLogUpstream[]);
/** The closed `decision` values of a ToolLog line (contract ToolLogDecision): every value the removed trace code could
 *  write. test/unit/gateway/category-log.test.ts ties this list to the type and the type to its sources. */
export const TOOL_LOG_DECISIONS = freeze([
  'refused', 'readonly', 'none', 'allow', 'stripped',
  'refused:participants_not_allowlisted', 'refused:organizer_not_allowlisted', 'refused:draft_only', 'refused:shared_calendar',
  'refused:participant_mismatch', 'refused:',
] as const satisfies readonly ToolLogDecision[]);
/** The closed `reason` values of a ToolLog line (contract ToolLogReason), tied as TOOL_LOG_DECISIONS is. */
export const TOOL_LOG_REASONS = freeze([
  'sent', 'sent_copy_claimed', 'sent_copy_failed', 'protected_folder',
  'ical_skipped', 'expansion_limit', 'instance_limit',
  'series_skipped:rrule_malformed', 'series_skipped:rrule_unsupported', 'series_skipped:rrule_too_large',
  'series_skipped:rrule_unsatisfiable', 'series_skipped:rrule_sparse', 'series_skipped:rrule_start',
  'series_skipped:rrule_multiple', 'series_skipped:series_too_large', 'series_skipped:library_error',
  'series_skipped:listing_budget',
  'vtimezone_unsafe', 'zone_cap',
  'create', 'update', 'delete', 'respond', 'calendar_write', 'assert_participants',
  'index_update_failed', 'card_too_large', 'card_etag_missing', 'duplicate_contact_name', 'contact_point_protected', 'gate',
] as const satisfies readonly ToolLogReason[]);

const TOOL_LOG_UPSTREAM_SET: ReadonlySet<string> = (() => {
  const s = newSet<string>();
  for (const v of TOOL_LOG_UPSTREAMS) setAdd(s, v);
  return s;
})();
const TOOL_LOG_DECISION_SET: ReadonlySet<string> = (() => {
  const s = newSet<string>();
  for (const v of TOOL_LOG_DECISIONS) setAdd(s, v);
  return s;
})();
const TOOL_LOG_REASON_SET: ReadonlySet<string> = (() => {
  const s = newSet<string>();
  for (const v of TOOL_LOG_REASONS) setAdd(s, v);
  return s;
})();

/**
 * D6a: a call's ToolLog over the call's logger and correlation id (ServiceContext.log and .correlationId); `ended` tells
 * whether the call has ended (then nothing is written). Never throws.
 *  - event(code, f): the narrow form, unchanged from the mail call context's: one `warn` line {cid, route?, status?,
 *    count?, durMs (from `ms`)?, reason? (/^[a-z][a-z0-9_]{0,40}$/)}; `gate` adds decision 'refused'; `source` writes
 *    event `upstream`; an unknown code writes nothing.
 *  - line(l): one line at `l.level` with event `l.event` (anything else: nothing), the fields {cid (unless `cid: false`),
 *    upstream, decision, reason, code, count}, each only when present and within its closed set (count: a non-negative
 *    safe integer); `code` is derived from `codeOf` exactly as the old send path wrote it: a BridgeError's code
 *    (instanceof), else errName (the constructor name, or the typeof). The logger orders the fields, so the line is the
 *    one the service logger wrote for the same fields before D6a.
 */
export function createToolLog(log: Logger, cid: string, ended: () => boolean): ToolLog {
  return freeze({
    event: freeze((code: 'gate' | 'quota' | 'upstream' | 'source', f: SafeLogFields): void => {
      try {
        if (ended() || typeof code !== 'string' || !setHas(TOOL_LOG_CODES, code)) return;
        const fields: LogFields = { cid };
        // In this deploy every gate line a mail operation writes is a refusal (the old service's protected-folder line).
        if (code === 'gate') fields.decision = 'refused';
        if (typeof f === 'object' && f !== null) {
          const route = ownData(f, 'route');
          if (typeof route === 'string') fields.route = route;
          const status = ownData(f, 'status');
          if (typeof status === 'number' && isSafeInteger(status)) fields.status = status;
          const count = ownData(f, 'count');
          if (typeof count === 'number' && isSafeInteger(count)) fields.count = count;
          const ms = ownData(f, 'ms');
          if (typeof ms === 'number' && isSafeInteger(ms)) fields.durMs = ms;
          const reason = ownData(f, 'reason');
          if (typeof reason === 'string' && regExpTest(DETAIL_REASON, reason)) fields.reason = reason;
        }
        log.warn(code === 'source' ? 'upstream' : code, fields);
      } catch {
        // A log line never fails the call.
      }
    }),
    line: freeze((l: ToolLogLine): void => {
      try {
        if (ended() || typeof l !== 'object' || l === null) return;
        const level = ownData(l, 'level');
        const event = ownData(l, 'event');
        if (level !== 'info' && level !== 'warn' && level !== 'error') return;
        if (event !== 'gate' && event !== 'upstream') return;
        const fields: LogFields = {};
        if (ownData(l, 'cid') !== false) fields.cid = cid;
        const upstream = ownData(l, 'upstream');
        if (typeof upstream === 'string' && setHas(TOOL_LOG_UPSTREAM_SET, upstream)) fields.upstream = upstream as ToolLogUpstream;
        const decision = ownData(l, 'decision');
        if (typeof decision === 'string' && setHas(TOOL_LOG_DECISION_SET, decision)) fields.decision = decision;
        const reason = ownData(l, 'reason');
        if (typeof reason === 'string' && setHas(TOOL_LOG_REASON_SET, reason)) fields.reason = reason;
        const codeOf = ownData(l, 'codeOf');
        if (codeOf !== ABSENT) fields.code = codeOf instanceof BridgeError ? codeOf.code : errName(codeOf);
        const count = ownData(l, 'count');
        if (typeof count === 'number' && isSafeInteger(count) && count >= 0) fields.count = count;
        if (level === 'info') log.info(event, fields);
        else if (level === 'warn') log.warn(event, fields);
        else log.error(event, fields);
      } catch {
        // A log line never fails the call.
      }
    }),
  });
}

/** The policy of a read call: it permits nothing (read-only, draft-only, an invalid empty allowlist, every mail cap 0). */
function nothingPermitted(): CallPolicy {
  const caps: CallPolicy['caps'][number][] = [];
  for (const q of CATEGORIES.mail.quotaActions) caps.push(freeze({ scope: 'global' as const, action: q.name, limit: 0 }));
  return freeze({
    readOnly: true, draftOnly: true, allowlist: freeze({ set: freeze(newSet<string>()), invalid: true }), caps: freeze(caps),
  });
}

/** True for the tool whose mail category hook declares its outbound kind as email (hooks.ts mailHooks.outbound: exactly
 *  mail_send), read as an own data property of the category's hooks table; false for every other tool. Never throws. */
function sendsEmail(tool: string): boolean {
  try {
    const outbound = ownData(CATEGORIES.mail.hooks, 'outbound');
    return typeof outbound === 'object' && outbound !== null && ownData(outbound, tool) === 'email';
  } catch {
    return false;
  }
}

/** The old service's errName: the constructor name of a state failure (core objects only). */
function errName(e: unknown): string {
  return e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
    ? (e as { constructor: { name: string } }).constructor.name : typeof e;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) if (a[i] !== b[i]) return false;
  return true;
}

function sameList(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** A genuine array of strings (own data elements), at most `max` of them, as a frozen copy; null otherwise. */
function stringList(v: unknown, max: number): readonly string[] | null {
  if (typeof v !== 'object' || v === null || !isArray(v) || protoOf(v) !== ARRAY_PROTOTYPE) return null;
  const n = ownData(v, 'length');
  if (typeof n !== 'number' || n > max) return null;
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const x = ownData(v, `${i}`);
    if (typeof x !== 'string') return null;
    out.push(x);
  }
  return freeze(out);
}

/** The iCloud attempt as the context's input (the values the context read from the attempt before S2, unchanged). */
function icloudContextInput<T>(deps: AppDeps, sctx: ServiceContext, a: AttemptInput<T>): ContextInput {
  return {
    tool: a.tool, kind: a.kind, policy: a.policy, accountId: a.account.id, label: a.w.gwAccount.label, tags: a.w.binding.tags,
    baseCaps: a.w.baseCaps, manifest: a.w.manifest, capabilities: a.w.capabilities,
    recipe: a.w.decl.send === 'smtp' ? 'smtp' : null,
    threadRefOk: (v: unknown): boolean => v === ABSENT || v === undefined || v === null,
    submit: async (s): Promise<SendOutcome> => {
      await submitSmtp(deps, sctx, a.account, {
        from: s.entry.from, recipients: [...s.recipients], message: s.message, messageIdHeader: s.entry.messageIdHeader,
      });
      return freeze({ confirmed: true });
    },
    sendBccHeader: false,
  };
}

function callContext(deps: AppDeps, sctx: ServiceContext, a: ContextInput, p: ContextParts): ContextHandle {
  const state = deps.state;
  const log = sctx.log;
  const cid = sctx.correlationId;
  const write = a.kind === 'write';
  let ended = false;
  let drawn: { readonly uuid: string; readonly now: number } | null = null;
  const composed: Composed[] = p.registry.composed;
  let decision: { readonly recipients: readonly string[] } | null = null;
  const submitted = newSet<string>();
  const sent = newSet<string>();
  // Submission belongs to the send tool alone: the tool whose category hook declares its outbound kind as email (mail:
  // mail_send), read from the category's hooks table, never from a tool name written here.
  const emailTool = sendsEmail(a.tool);
  /** Submissions the daily send cap allowed in THIS call: each `quotaAllows('send', n)` answered yes adds n, each
   *  submission takes one. Per call (this closure), so nothing of another call counts. */
  let sendsAllowed = 0;
  /** Successful claims not yet released, per key. */
  const claimed = newMap<string, number>();

  const live = (): void => {
    if (ended) throw internal('session_closed');
  };
  /** A member that writes, sends or charges: never in a read call. */
  const writing = (): void => {
    live();
    if (!write) throw internal('read_session');
  };
  // A write call always has the facade's policy (checked before the session). A read call has none (reads never consult
  // policy): its ctx.policy permits nothing (read-only, draft-only, an invalid empty allowlist, every mail cap 0), a
  // fresh object per call, so no use of it can open anything and nothing of it is shared between calls.
  const callPolicy: CallPolicy = typeof a.policy === 'object' && a.policy !== null ? a.policy : nothingPermitted();
  const policy = (): CallPolicy => callPolicy;
  const quotaKey = (action: unknown, n: unknown): QuotaActionName => {
    if (typeof action !== 'string' || !setHas(QUOTA_ACTION_SET, action)) throw new BridgeError('internal');
    if (typeof n !== 'number' || !isSafeInteger(n) || n < 1) throw new BridgeError('internal');
    return action as QuotaActionName;
  };

  // ----- daily caps: D6b stage 2 charges through src/gateway/quotas.ts (chargeQuota, quotaAllows) over the call's policy and the
  // call's account. One scope (every policy the gateway synthesizes today) is exactly the old single-key call on the account's
  // key (bare keys for `icloud`), with the same `quota` log lines and the same errors, in the order the category asks; caps on
  // two or more scopes (declared configs, P8) become one consumeQuotas call. -----
  const quotaLog = { log, cid };

  const account: AccountSummary = freeze({
    id: a.accountId,
    label: a.label,
    tags: freeze([...a.tags]),
    address: p.address,
    selfAddresses: freeze([] as string[]),
    timeZone: deps.cfg.timeZone,
  });

  const toolLog: ToolLog = createToolLog(log, cid, () => ended);

  const unavailable = (): never => { throw new BridgeError('internal'); };

  const ctx: CallContext<MailCapability> = freeze({
    tool: a.tool,
    account,
    caps: ((): ReadonlySet<MailCapability> => {
      const s = newSet<MailCapability>();
      for (const c of a.baseCaps) setAdd(s, c);
      return s;
    })(),
    policy: callPolicy,
    ids: freeze({ encode: freeze((_kind: string, _local: string): string => unavailable()) }),
    deadlineAt: sctx.deadlineAt,
    signal: sctx.signal,
    budget: freeze({ expansionIterations: p.budget }),
    log: toolLog,
    idempotencyKey: null,
    clientId: freeze((_format: 'base32hex' | 'uuid'): string => unavailable()),

    quota: freeze(async (action: QuotaActionName, n: number, detail: QuotaRefusalDetail = {}): Promise<void> => {
      writing();
      const key = quotaKey(action, n);
      await chargeQuota(state, policy(), a.accountId, key, n, detail, quotaLog);
    }),

    quotaAllows: freeze(async (action: QuotaActionName, n: number): Promise<boolean> => {
      writing();
      const key = quotaKey(action, n);
      const allowed = await quotaAllowsFor(state, policy(), a.accountId, key, n, quotaLog);
      if (allowed && key === 'send') sendsAllowed += n;
      return allowed;
    }),

    outbound: freeze((d: OutboundDecision): void => {
      writing();
      if (!emailTool) throw gateMismatch();
      if (typeof d !== 'object' || d === null || ownData(d, 'kind') !== 'email') throw gateMismatch();
      const recipients = stringList(ownData(d, 'recipients'), LIMITS.maxRecipients);
      if (recipients === null) throw gateMismatch();
      decision = freeze({ recipients });
    }),

    compose: freeze((mode: 'send' | 'draft', request: ComposeRequest): ComposedMessage => {
      writing();
      if (mode !== 'send' && mode !== 'draft') throw new BridgeError('internal');
      // A message for submission is composed only in the send tool's call (a send that falls back to a draft composes
      // the draft form in that same call; the draft tool composes drafts only).
      if (mode === 'send' && !emailTool) throw gateMismatch();
      const from = p.address;
      if (from === null) throw new BridgeError('disabled');
      // One uuid and one clock reading per call, drawn at the first compose in the old service's order (uuid, then the clock).
      if (drawn === null) {
        const uuid = crypto.randomUUID();
        const now = deps.now();
        drawn = freeze({ uuid, now });
      }
      const { uuid, now } = drawn;
      const r = composeMessage({
        mode, from, to: request.to, cc: request.cc, bcc: request.bcc, subject: request.subject, body: request.body,
        reply: request.reply, forward: request.forward, quoteOriginal: request.quoteOriginal, now, uuid: () => uuid,
        // S2 (finding C-1): a REST recipe takes the recipients from the headers, so its send form keeps Bcc; never iCloud.
        ...(mode === 'send' && a.sendBccHeader === true ? { sendBccHeader: true } : {}),
      });
      const kept = copyGenuineBytes(r.bytes);
      if (kept === null) throw new BridgeError('internal');
      const envelopeRecipients = freeze([...r.envelopeRecipients]);
      composed.push(freeze({ mode, bytes: kept, messageIdHeader: r.messageIdHeader, from, envelopeRecipients }));
      return freeze({ mode, bytes: r.bytes, messageIdHeader: r.messageIdHeader, from, envelopeRecipients });
    }),

    snapshotOf: freeze(() => null),
    backup: freeze(async (_op: 'update' | 'delete'): Promise<number> => {
      live();
      throw internal('backup_failed');
    }),

    send: freeze(async (r: SendRequest): Promise<SendOutcome> => {
      writing();
      // Only in the send tool's call, and only after the daily send cap was asked in this call and allowed a submission.
      if (!emailTool || sendsAllowed < 1) throw gateMismatch();
      if (typeof r !== 'object' || r === null) throw gateMismatch();
      const threadRef = ownData(r, 'threadRef');
      // iCloud: none at all. A REST call: none, or (gmail-send) a thread reference the checked connector returned in this call.
      if (!a.threadRefOk(threadRef)) throw gateMismatch();
      const message = ownData(r, 'message');
      const bytes = typeof message === 'object' && message !== null ? copyGenuineBytes(ownData(message, 'bytes')) : null;
      if (bytes === null) throw gateMismatch();
      // The bytes must be a send-mode message composed in this call, not submitted before.
      let entry: Composed | undefined;
      for (const c of composed) if (c.mode === 'send' && sameBytes(c.bytes, bytes)) entry = c;
      if (entry === undefined || setHas(submitted, entry.messageIdHeader)) throw gateMismatch();
      // An email decision, for exactly that message's envelope (same recipients, same order, same spelling).
      const d = decision;
      if (d === null || !sameList(d.recipients, entry.envelopeRecipients)) throw gateMismatch();
      if (a.recipe === null) throw new BridgeError('internal');
      const message2 = copyGenuineBytes(entry.bytes);
      if (message2 === null) throw new BridgeError('internal');
      // Defence in depth, immediately before submission: the old service's gate decision, run again over the recorded recipients
      // against the call's policy object as it is NOW, must be `send` for exactly those recipients.
      const regate = decideRecipientsFor(callPolicy, [...d.recipients]);
      if (regate.decision !== 'send' || !isArray(regate.recipients) || !sameList(regate.recipients, d.recipients)) throw gateMismatch();
      sendsAllowed -= 1;
      setAdd(submitted, entry.messageIdHeader);
      // The binding's recipe (iCloud: submitSmtp, while the IMAP session is open; REST: rest-send.ts submitRest).
      const outcome = await a.submit({
        entry, message: message2, recipients: d.recipients, threadRef: typeof threadRef === 'string' ? threadRef : null,
      });
      setAdd(sent, entry.messageIdHeader);
      return outcome;
    }),

    claimOnce: freeze(async (purpose: 'sent-append', key: string): Promise<boolean> => {
      writing();
      if (purpose !== 'sent-append' || typeof key !== 'string' || !setHas(sent, key)) throw gateMismatch();
      const ok = (await state.claimOnce('sent-append', key, SENT_CLAIM_TTL_SEC)) ? true : false;
      if (ok) mapSet(claimed, key, (mapGet(claimed, key) ?? 0) + 1);
      return ok;
    }),

    // Not async: the state's own promise is returned, so a caller's `.catch(() => undefined)` behaves exactly as in the
    // old service.
    // Valid once per successful claim of the key in this call.
    releaseOnce: freeze((purpose: 'sent-append', key: string): Promise<void> => {
      writing();
      const held = typeof key === 'string' ? mapGet(claimed, key) : undefined;
      if (purpose !== 'sent-append' || held === undefined || held < 1) throw gateMismatch();
      mapSet(claimed, key, held - 1);
      return state.releaseOnce('sent-append', key);
    }),

    liveCapabilities: freeze(async (): Promise<ReadonlySet<MailCapability>> => {
      live();
      let raw: unknown;
      try {
        raw = await apply(a.capabilities, a.manifest, [p.handles]);
      } catch (e) {
        throw p.errors.sanitize(e, 'capabilities');
      }
      const list = stringList(raw, MAIL_CAPABILITIES.length * 2);
      if (list === null) throw p.errors.invalidOutput('capabilities', { path: [], code: 'invalid_type' });
      const out = newSet<MailCapability>();
      for (let i = 0; i < list.length; i++) {
        const c = list[i] as string;
        if (!setHas(MAIL_CAPABILITY_SET, c)) throw p.errors.invalidOutput('capabilities', { path: [i], code: 'invalid_value' });
        setAdd(out, c as MailCapability);
      }
      return out;
    }),

    // S2 (finding C-4): what the category decided this call may change, for the write inspectors (restCallState). A write
    // call only; plain data copied; bounded.
    recordWriteTargets: freeze((t: WriteTargets): void => {
      writing();
      if (typeof t !== 'object' || t === null) throw gateMismatch();
      const messages = stringList(ownData(t, 'messages'), LIMITS.mailUpdateMaxIds);
      const destination = ownData(t, 'destination');
      if (messages === null || (destination !== null && typeof destination !== 'string')) throw gateMismatch();
      const reg = p.registry;
      for (const m of messages) {
        if (reg.targets.includes(m)) continue;
        if (reg.targets.length >= MAX_WRITE_TARGETS) throw gateMismatch();
        reg.targets.push(m);
      }
      if (typeof destination === 'string' && !reg.resolved.includes(destination)) {
        if (reg.resolved.length >= MAX_WRITE_DESTINATIONS) throw gateMismatch();
        reg.resolved.push(destination);
      }
    }),
  });

  return freeze({ ctx, end: freeze((): void => { ended = true; }) });
}

// =====================================================================================================================
// REST mail calls (S2; was "Linked mail calls", D4c-mail-3 "linked mail, enforcing", C§21)
//
// runRestMailCall is the entry point of every mail tool call of a REST account: a panel account signed in with Microsoft
// (connector graph-mail) or Google (gmail-mail). It replaces runLinkedMailCall, which served the two read-only linked
// accounts, and serves reads AND writes over the same bearer handles. The entry (src/categories/mail/entry.ts) uses it so:
//
//   const api = await openRestMailVault(deps, sctx, 'mail_update', account);     // where it used to call openVault
//   …the input validated, the write policy resolved (requireBindingPolicy(deps, 'mail', account))…
//   return runRestMailCall(deps, sctx, { tool: 'mail_update', account, api, policy }, (ctx, conn, rest) => runMailUpdate(ctx, conn, req, rest));
//
// THE ABILITIES (restCallAbilities; the security rule "REST writes"). What a call may do at the provider is computed by
// the core from the CALL (the tool) and the BINDING (its switches and its effective policy, read from the request's
// configuration on every call, never cached across calls), never from the connector and never from the stored sign-in:
//  - a read tool: {write: false, send: false};
//  - mail_update and mail_draft: {write: ops.write ∧ ¬readOnly, send: false};
//  - mail_send: {write: ops.send ∧ ¬readOnly, send: ops.send ∧ ¬readOnly ∧ ¬draftOnly}.
// `ops` is the binding's after the legacy layer's CAP_MAIL_* switches. openRestMailVault opens the vault with exactly
// these (the vault drops `send` further when the stored sign-in cannot submit, which makes the call draft-only); every
// API request the vault sends carries them to the egress, whose method-and-path table refuses a write or send request
// the call may not make (the outer pin). So a binding whose writing is switched off cannot write in its very next call,
// whatever its token allows.
//
//  1. The spec: a mail tool, an account id, the vault opened for that account, and (write tools only, required) the
//     binding's effective policy; anything else → bare internal, no line, no I/O.
//  2. The wiring (restWiring): the account's mail binding in the request's gateway model; its connector (graph-mail or
//     gmail-mail, the only REST mail connectors) through manifestFor (the test seam applies); a declaration of that id,
//     of the mail category, authenticating with OAuth at the provider of the binding's app, with exactly one bearer
//     endpoint; the route checker compiled once per isolate and hostname (compiledFor) and bound with the binding's
//     settings; the base capabilities, all in the mail vocabulary. The abilities are computed again (restCallAbilities)
//     and the vault's must not exceed them; its account must be the spec's and its kind the connector's (a vault opened
//     for a read tool, or for another account, is never used for a write). A failure is one `internal_error` line
//     {cid, tool, reason, connector?, code?} and a bare internal.
//  3. The bearer transport: its host is the bound checker's entry host of the endpoint; its `request` is the vault's raw
//     request wrapped by the call's recorder (below). The handle runs the checker BEFORE the vault is asked for a token,
//     so a request no declared route accepts is refused before any byte leaves (ENFORCING). The connector never sees a
//     token. A GET is retried by the vault as it always was; a POST or PATCH never (except once after a 401).
//  4. The handles: a read call (read tools) or a write call (mail_update, mail_draft, mail_send). `writable` is the
//     handles' binding fact (SEC-84): in a write call exactly the call's write ability (so a write route exists only
//     then); in a read call whether the binding may write at all (not read-only under its policy, write or send switched
//     on), so that a write route in a read call is refused for what it is (internal{route_refused}, write_in_read_call)
//     and on a read-only binding as disabled{read_only}, as for iCloud; a read call never writes either way (the handle
//     refuses every write route of a read call, and its abilities at the egress are none). The binding's settings, transports {bearer}
//     only, the account (id, the vault's address, no self addresses, the configured time zone), and the call state:
//     NO_CALL_STATE's members plus composedDrafts() (private copies of every draft-mode message ctx.compose produced in
//     this call) and threadRefs() (every value the checked connector's threadRef returned in this call), which the
//     draft inspectors require (a draft body equal to a composed draft; a threadId the call recorded); and (review
//     finding C-4) resolved() and targets(): the destinations and messages the category recorded through
//     ctx.recordWriteTargets, which the move, label, flag and trash inspectors require. In a WRITE call the handles also
//     get the tool's write routes (REST_WRITE_ROUTES: draft-create only for mail_draft and mail_send; the flag, move,
//     modify and trash routes only for mail_update) and the call's ONE write gate, the gate the checked connector enters
//     for update and saveDraft (review finding C-2): any other write route, and any write route sent from a read method
//     (fetchMessage, threadRef, resolveContainer, …), is refused (internal{route_refused}) before any request.
//  5. The connector from create(handles), behind the SAME checked-connector factory as iCloud (a write method refused in
//     a read call), with the recorder's coreError, the linked detail rules and the thread-reference hook.
//  6. The shared call context (callContext, the iCloud context's very function): quotas charged to the account
//     (`<action>@a:<account>`, src/gateway/quotas.ts), compose from the vault's address, the outbound decision, and
//     ctx.send dispatching on the declaration's recipe: graph-sendmail and gmail-send run src/gateway/rest-send.ts
//     submitRest after every check iCloud's send makes. Both recipes take the recipients from the message's headers, so a
//     send-mode message of a REST call keeps its Bcc header (compose.ts sendBccHeader; review finding C-1). A read call's context permits nothing (every writing member
//     refuses with internal{read_session}).
//  7. fn(ctx, conn, rest) with rest = {upstream: 'graph' | 'gmail', sentCopy} from the declaration; in `finally` the
//     context, the checked connector, the handles and the recorder are ended, in that order.
// No IMAP session: no circuit and no login quota; nothing here retries.
//
// THE RECORDER (httpCoreErrors, exported for the test kit's bearer mode and the DAV calls): the HTTP counterpart of the
// session scope's record (session-scope.ts). An error raised BELOW the connector reaches the sanitizer through connector
// code, which must rethrow it as it is; that "the core raised this very object in this call" is a fact the core records
// at the moment of the raise, under the object's identity (a key a connector cannot forge), never a property a connector
// could set. `wrap(f)` gives the transport function whose rejection with a BridgeError (from the vault, its refresh and
// the egress: re-link, refused or unavailable sign-in, a write status, deadline, redirect, network, timeout, too_large,
// the abilities pin) is recorded before it is passed on unchanged; `record` is the handles' error hook (every refusal,
// and the upstream_unavailable{network} the bearer sender makes of anything else a transport throws). The recorder
// vouches ONLY for a BridgeError (prototype exactly BridgeError.prototype) with an own data `code` of the ErrorCode
// vocabulary and an own data plain `detail` whose own properties are data properties holding a string or a finite
// number; anything else is passed on unrecorded (the sanitizer then holds it to the closed connector vocabulary). FROZEN
// WHEN RECORDED: at that moment, before any connector code can see it, the error object and its detail are frozen; what
// a `cause` holds is never touched. `coreError(e)` answers the sanitizer's question by identity (the recorded object
// while it is exactly as recorded, else the error as recorded, rebuilt; undefined for anything not recorded), never
// throws and runs no code of `e`. After `end()` nothing more is recorded. One recorder per call.
//
// HINTS ON VOUCHED ERRORS. The iCloud rules (keptErrorDetail, withinDetailRules) admit no hint: the IMAP session never
// attaches one. The vault does (VAULT_HINTS, closed, built from the vault's and the providers module's own functions),
// so the checked connectors built here take linkedCoreDetailRules as their `coreDetailRules`: the withinDetailRules
// rule, plus a hint EQUAL to one of VAULT_HINTS, plus, for too_large only, the two token-answer reasons the egress spells
// with a hyphen (`m365-token_response`, `google-token_response`), which DETAIL_REASON refuses. They apply only to errors
// the recorder vouched for (identity): a connector's own error is held to the closed connector vocabulary as before.
// test/unit/gateway/linked-errors-scan.test.ts proves that every error the vault, the providers module, the egress's
// API fetch and the handle's HTTP path construct passes unchanged.
//
// (Import declarations are hoisted: these load with the ones at the top of the file and sit here with the section that
// uses them.)
import type { MailRestBinding } from '../categories/mail/ops/update';
import { policyForBinding, type EffectivePolicy } from '../core/policy';
import { isPanelOAuthApp } from '../config/schema';
import { openRestVault, writeStatusError, type RestVault, type VaultAbilities } from './oauth/access';
import { KIND_OF, PROVIDER_NAMES, relinkHint, signInAgainHint, type OAuthApp, type RestKind } from './oauth/providers';
import type { BearerTransport } from './handles';
import type { RestCallStateView } from './inspect';
import { submitRest } from './rest-send';
import { boundHosts } from './routes';

export type { MailRestBinding } from '../categories/mail/ops/update';

// ---------------------------------------------------------------------------------------------------------------------
// The recorder of errors raised below the connector

/** What the recorder keeps about an error it vouches for (read through descriptors only; `stack` is never read). */
interface HttpRaised {
  /** The own property names of the error object (never their values). */
  readonly names: readonly string[];
  /** The own `message` data property's value, or ABSENT. */
  readonly message: unknown;
  readonly code: ErrorCode;
  readonly detail: object;
  readonly detailProto: object | null;
  /** The detail's own data properties, in order. */
  readonly entries: readonly (readonly [string, string | number])[];
}

/**
 * The code and detail of `e` when the recorder may vouch for it: a BridgeError (prototype exactly BridgeError.prototype)
 * with an own data `code` of the ErrorCode vocabulary and an own data `detail` that is a plain object (Object.prototype or
 * null prototype, no symbol key) whose own properties are data properties holding a string or a finite number. Null
 * otherwise. Descriptors only: no getter runs.
 */
function vouchable(e: object): { readonly code: ErrorCode; readonly detail: object } | null {
  if (protoOf(e) !== BridgeError.prototype) return null;
  const code = ownData(e, 'code');
  if (typeof code !== 'string' || !setHas(ERROR_CODE_SET, code)) return null;
  const detail = ownData(e, 'detail');
  if (typeof detail !== 'object' || detail === null || isArray(detail)) return null;
  const proto = protoOf(detail) as object | null;
  if ((proto !== objectPrototype && proto !== null) || ownSymbols(detail).length > 0) return null;
  const names = ownNames(detail);
  for (let i = 0; i < names.length; i++) {
    const v = ownData(detail, names[i] as string);
    if (typeof v !== 'string' && !(typeof v === 'number' && isFiniteNumber(v))) return null;
  }
  return { code: code as ErrorCode, detail };
}

/** The record of a vouched (and by now frozen) error. */
function httpRecordOf(e: object, code: ErrorCode, detail: object): HttpRaised {
  const entries: (readonly [string, string | number])[] = [];
  const names = ownNames(detail);
  for (let i = 0; i < names.length; i++) {
    const k = names[i] as string;
    entries.push(freeze([k, ownData(detail, k) as string | number] as const));
  }
  return freeze({
    names: freeze(ownNames(e)), message: ownData(e, 'message'), code, detail, detailProto: protoOf(detail) as object | null,
    entries: freeze(entries),
  });
}

/** True while `e` is exactly what `r` recorded (prototype, own names, message, code, the detail object and its contents). */
function httpIntact(e: object, r: HttpRaised): boolean {
  if (protoOf(e) !== BridgeError.prototype) return false;
  const names = ownNames(e);
  if (names.length !== r.names.length) return false;
  for (let i = 0; i < names.length; i++) if (names[i] !== r.names[i]) return false;
  if (ownData(e, 'message') !== r.message || ownData(e, 'code') !== r.code || ownData(e, 'detail') !== r.detail) return false;
  if (protoOf(r.detail) !== r.detailProto) return false;
  const detailNames = ownNames(r.detail);
  if (detailNames.length !== r.entries.length) return false;
  for (let i = 0; i < r.entries.length; i++) {
    const [k, v] = r.entries[i] as readonly [string, string | number];
    if (detailNames[i] !== k || ownData(r.detail, k) !== v) return false;
  }
  return true;
}

/** The error as the core raised it, rebuilt from its record (own data properties defined, never assigned). */
function httpRebuilt(r: HttpRaised): BridgeError {
  const detail: Record<string, unknown> = {};
  for (let i = 0; i < r.entries.length; i++) {
    const [k, v] = r.entries[i] as readonly [string, string | number];
    defineProperty(detail, k, { value: v, writable: true, enumerable: true, configurable: true });
  }
  return new BridgeError(r.code, detail as SafeDetail);
}

/** The recorder of one linked call (see the section's header). Core only: a connector never holds it. */
export interface HttpCoreErrors {
  /** f's result; or, when f throws or rejects with a BridgeError the recorder may vouch for: that error frozen (and its
   *  detail all the way down), recorded by identity and rethrown as the SAME object. Anything else is rethrown
   *  unrecorded (the handle turns a non-BridgeError into upstream_unavailable{network} and records that). */
  wrap<A extends unknown[], R>(f: (...args: A) => Promise<R>): (...args: A) => Promise<R>;
  /** ConnectorInstanceInput.recordError: records (and freezes) a BridgeError the handle raises. A plain function (no
   *  `this`); never throws. */
  record(e: BridgeError): void;
  /** As ImapSessionScope.coreError: the recorded object while it is exactly as recorded, else the error as recorded
   *  (rebuilt); undefined for anything not recorded. Never throws; runs no code of `e`. */
  coreError(e: unknown): unknown;
  /** Later records are no-ops. Idempotent. */
  end(): void;
}

/** A new recorder: one per REST call (runRestMailCall) or DAV call, or per connector instance in the test kit's bearer mode. */
export function httpCoreErrors(): HttpCoreErrors {
  let ended = false;
  const raised = newWeakMap<object, HttpRaised>();
  /** Freezes, then records, an error the core raised in this call; anything the recorder may not vouch for, anything
   *  already recorded and everything after end() is left as it is. Never throws. */
  const note = (e: unknown): void => {
    try {
      if (ended || typeof e !== 'object' || e === null || weakMapGet(raised, e) !== undefined) return;
      const v = vouchable(e);
      if (v === null) return;
      freeze(e);
      freeze(v.detail);
      weakMapSet(raised, e, httpRecordOf(e, v.code, v.detail));
    } catch {
      // Not recorded: the sanitizer then holds the value to the closed connector vocabulary.
    }
  };
  return freeze({
    wrap: freeze(<A extends unknown[], R>(f: (...args: A) => Promise<R>): ((...args: A) => Promise<R>) => {
      if (typeof f !== 'function') throw new BridgeError('internal');
      return freeze(async (...args: A): Promise<R> => {
        try {
          return (await apply(f, undefined, args)) as R;
        } catch (e) {
          note(e);
          throw e;
        }
      });
    }),
    record: freeze((e: BridgeError): void => { note(e); }),
    coreError: freeze((e: unknown): unknown => {
      if (typeof e !== 'object' || e === null) return undefined;
      const r = weakMapGet(raised, e);
      if (r === undefined) return undefined;
      let same: boolean;
      try {
        same = httpIntact(e, r);
      } catch {
        same = false;
      }
      return same ? e : httpRebuilt(r);
    }),
    end: freeze((): void => { ended = true; }),
  });
}

// ---------------------------------------------------------------------------------------------------------------------
// The detail rules of vouched errors

/** The REST kinds (src/gateway/oauth/providers.ts RestKind), in a fixed order. */
const REST_KINDS: readonly RestKind[] = freeze(['m365', 'gmail'] as const);

/** The `disabled{account_not_linked}` hint openRestVault gives an account nobody has signed in to (restated: the vault
 *  builds it inline; test/unit/gateway/linked-errors-scan.test.ts drives the real vault and finds this very text). */
export function notLinkedHint(p: RestKind): string {
  return `The owner has not signed in to this ${PROVIDER_NAMES[p]} account yet (owner page, Accounts).`;
}

/** Every hint the vault's write-status mapping gives `p` (writeStatusError itself, over every status branch it maps). */
function writeStatusHints(p: RestKind): string[] {
  const out: string[] = [];
  const enc = new TextEncoder();
  const res = (status: number, body = ''): { status: number; headers: Headers; bytes: Uint8Array } => ({ status, headers: new Headers(), bytes: enc.encode(body) });
  const samples = [
    writeStatusError(p, 'POST', '/', res(400)),
    writeStatusError(p, 'POST', '/', res(401)),
    writeStatusError(p, 'POST', '/', res(403, '{"error":{"code":"ErrorAccessDenied"}}')),
    writeStatusError(p, 'POST', '/', res(403, '{"error":{"errors":[{"reason":"domainPolicy"}]}}')),
    writeStatusError(p, 'POST', '/', res(403)),
    writeStatusError(p, 'PATCH', '/', res(500)),
  ];
  for (const e of samples) if (typeof e.detail.hint === 'string') out.push(e.detail.hint);
  return out;
}

/**
 * The hints the token vault attaches to errors it raises below the connector, closed, per provider: relinkHint (a
 * re-link, a refused grant: providers.ts grantFailure, access.ts refresh and unopenable links), the "sign-in is
 * temporarily unavailable" hint grantFailure builds inline, signInAgainHint (insufficient_scope: the floor, a 403
 * ErrorAccessDenied / insufficientPermissions), the account_not_linked hint, and every hint of the write-status mapping
 * (writeStatusError: rejected, re-link, sign in again, the administrator's block, forbidden, unavailable). Each once.
 * S2 fix pass B-2: also the app-credentials hint grantFailure builds inline for upstream_auth_failed{app_credentials_rejected}
 * (the same text as providers.ts appCredentialsHint; test/unit/gateway/linked-call.test.ts ties the two).
 */
export const VAULT_HINTS: readonly string[] = ((): readonly string[] => {
  const all: string[] = [];
  for (const p of REST_KINDS) {
    all.push(relinkHint(p), `${PROVIDER_NAMES[p]} sign-in is temporarily unavailable; retry later.`, signInAgainHint(p), notLinkedHint(p));
    all.push(`${PROVIDER_NAMES[p]} refused this app's client id or secret. The owner must check the app on the owner page (Provider apps): the secret may have expired, or the wrong value was pasted.`);
    all.push(...writeStatusHints(p));
  }
  const out: string[] = [];
  for (const h of all) if (!out.includes(h)) out.push(h);
  return freeze(out);
})();

/** The reasons the egress gives a token answer over its cap (core/egress.ts, `${LINKED_TARGET_LABELS[target]}_response`
 *  for the two token targets): today's client sees them, and their hyphen fails DETAIL_REASON. Admitted for too_large only. */
const TOKEN_ANSWER_REASONS: readonly string[] = freeze(['m365-token_response', 'google-token_response']);

/** True when `v` is a string equal (===) to an element of `list`. */
function listedString(list: readonly string[], v: unknown): boolean {
  if (typeof v !== 'string' || !isArray(list)) return false;
  for (let i = 0; i < list.length; i++) if (list[i] === v) return true;
  return false;
}

/**
 * The detail rules for an error the HTTP recorder vouched for (see the section's header): true unless `e` is a BridgeError
 * whose detail they would change. Those of withinDetailRules, plus an own `hint` holding a string EQUAL to one of `hints`,
 * plus, for too_large only, a `reason` that is one of the two token-answer reasons. Own data properties only (an accessor
 * is never run and passes nothing). Never throws (false).
 */
export function withinLinkedDetailRules(e: unknown, hints: readonly string[]): boolean {
  try {
    if (typeof e !== 'object' || e === null || protoOf(e) !== BridgeError.prototype) return true;
    const d = ownData(e, 'detail');
    if (typeof d !== 'object' || d === null) return false;
    const proto = protoOf(d) as object | null;
    if (proto !== objectPrototype && proto !== null) return withinDetailRules(e);
    const tokenAnswer = ownData(e, 'code') === 'too_large';
    const kept = keptErrorDetail(d) as Record<string, unknown>;
    const names = ownNames(d);
    for (let i = 0; i < names.length; i++) {
      const k = names[i] as string;
      const v = ownData(d, k);
      if (k === 'hint') {
        if (!listedString(hints, v)) return false;
      } else if (!(k === 'reason' && tokenAnswer && listedString(TOKEN_ANSWER_REASONS, v))) {
        if (!hasOwn(kept, k) || kept[k] !== v) return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

/** The detail rules of every checked connector a REST call builds (CheckedMailConnectorInput.coreDetailRules); exported
 *  so the test kit's bearer mode builds its checked connector exactly as runRestMailCall does. */
export const linkedCoreDetailRules: (e: unknown) => boolean = freeze((e: unknown): boolean => withinLinkedDetailRules(e, VAULT_HINTS));

// ---------------------------------------------------------------------------------------------------------------------
// The abilities and the vault

/** The mail tools a REST account serves. */
export type RestMailTool = 'mail_list_folders' | 'mail_search' | 'mail_get' | 'mail_get_attachment' | 'mail_update' | 'mail_draft' | 'mail_send';
/** The read tools (a read call: no context member that writes, no write route). */
export const REST_READ_TOOLS: readonly RestMailTool[] = freeze(['mail_list_folders', 'mail_search', 'mail_get', 'mail_get_attachment'] as const);
/** The write tools (a write call), in the order of the tool list. */
export const REST_WRITE_TOOLS: readonly RestMailTool[] = freeze(['mail_update', 'mail_draft', 'mail_send'] as const);

const REST_READ_SET: ReadonlySet<string> = (() => {
  const s = newSet<string>();
  for (const t of REST_READ_TOOLS) setAdd(s, t);
  return s;
})();
const REST_WRITE_SET: ReadonlySet<string> = (() => {
  const s = newSet<string>();
  for (const t of REST_WRITE_TOOLS) setAdd(s, t);
  return s;
})();

/** What the core knows of each REST mail connector: its provider, its REST kind, the `upstream` of its log lines and the
 *  one send recipe it may declare. Fixed: no other connector is a REST mail connector. */
export const REST_MAIL_CONNECTORS: Readonly<Record<'graph-mail' | 'gmail-mail', {
  readonly provider: 'microsoft' | 'google'; readonly kind: RestKind; readonly upstream: 'graph' | 'gmail'; readonly recipe: 'graph-sendmail' | 'gmail-send';
}>> = freeze({
  'graph-mail': freeze({ provider: 'microsoft', kind: 'm365', upstream: 'graph', recipe: 'graph-sendmail' } as const),
  'gmail-mail': freeze({ provider: 'google', kind: 'gmail', upstream: 'gmail', recipe: 'gmail-send' } as const),
});
type RestConnectorMeta = (typeof REST_MAIL_CONNECTORS)[keyof typeof REST_MAIL_CONNECTORS];

/**
 * S2 (review finding C-2): the write routes each write tool of a REST call may use, per connector, by route name. The
 * handles refuse every other write route of the declaration (internal{route_refused}, write_route_not_allowed), so a
 * call whose write ability exists for one purpose cannot be used for another: mail_draft and mail_send create drafts only
 * (the Graph send recipe's own draft is a core request, never a connector route), mail_update changes flags, moves and
 * trashes only. A route named here that the declaration lacks is never matched; a write route the declaration adds is
 * refused in every tool until it is listed here. test/unit/gateway/linked-call.test.ts ties the lists to the declarations.
 */
export const REST_WRITE_ROUTES: Readonly<Record<'graph-mail' | 'gmail-mail', Readonly<Record<'mail_update' | 'mail_draft' | 'mail_send', readonly string[]>>>> = freeze({
  'graph-mail': freeze({
    mail_update: freeze(['message-flags', 'message-move']), mail_draft: freeze(['draft-create']), mail_send: freeze(['draft-create']),
  }),
  'gmail-mail': freeze({
    mail_update: freeze(['message-modify', 'message-trash']), mail_draft: freeze(['draft-create']), mail_send: freeze(['draft-create']),
  }),
});

/** The write routes `tool` may use on connector `id` (REST_WRITE_ROUTES), or an empty list (a read tool, another
 *  connector: no write route at all). Never throws. */
export function restWriteRoutes(id: string, tool: string): readonly string[] {
  if ((id !== 'graph-mail' && id !== 'gmail-mail') || (tool !== 'mail_update' && tool !== 'mail_draft' && tool !== 'mail_send')) return freeze([]);
  return REST_WRITE_ROUTES[id][tool];
}

const ACCOUNT_ID_RE = /^[a-z][a-z0-9-]{1,30}$/;
const NO_ABILITIES: VaultAbilities = freeze({ write: false, send: false });

/** One REST mail binding as the request's gateway model holds it. */
interface RestBinding {
  readonly gwAccount: GatewayAccount;
  readonly binding: GatewayBinding;
  readonly meta: RestConnectorMeta;
  readonly app: OAuthApp;
  readonly policy: EffectivePolicy | null;
  readonly ops: { readonly read: boolean; readonly write: boolean; readonly send: boolean };
}

/**
 * The REST mail binding of `account` in the request's gateway model (deps.cfg, the settings overlay of this request), or
 * a reason it has none: the account and its mail binding, a REST mail connector, the account's OAuth app (a panel app of
 * the connector's provider), the binding's effective policy (policyForBinding, null when unavailable) and its ops after
 * the legacy layer (a CAP_MAIL_* switch that turns an op off turns it off here). Read fresh on every call. Never throws.
 */
function restBindingOf(deps: Pick<AppDeps, 'env' | 'cfg'>, account: string): RestBinding | 'binding_unavailable' | 'app_unavailable' {
  try {
    if (typeof account !== 'string' || !regExpTest(ACCOUNT_ID_RE, account) || account === LEGACY_ACCOUNT) return 'binding_unavailable';
    const model = getGatewayConfigFor(deps.env, deps.cfg);
    const gwAccount = model.accounts.find((x) => x.id === account);
    const binding = gwAccount?.services.mail;
    if (gwAccount === undefined || binding === undefined || gwAccount.auth.kind !== 'oauth2') return 'binding_unavailable';
    const connector = binding.connector as string;
    if (connector !== 'graph-mail' && connector !== 'gmail-mail') return 'binding_unavailable';
    const meta = REST_MAIL_CONNECTORS[connector];
    const appId = gwAccount.auth.app;
    const app = hasOwnProperty(model.oauthApps, appId) ? model.oauthApps[appId] : undefined;
    if (!isPanelOAuthApp(app) || app.provider !== meta.provider) return 'app_unavailable';
    // The deployment's ceilings: the legacy layer's CAP_MAIL_* (declared mode) and the CAP_MAIL_* switches themselves
    // (cfg.flags, synthesized mode), which remain ceilings for every mail account.
    const flags = deps.cfg.flags;
    const off = (op: 'read' | 'write' | 'send'): boolean => (model.legacy !== null && model.legacy.opsOff.some((o) => o.category === 'mail' && o.op === op))
      || flags[op === 'read' ? 'mail.read' : op === 'write' ? 'mail.write' : 'mail.send'] !== true;
    const ops = freeze({
      read: binding.ops.read === true && !off('read'),
      write: binding.ops.write === true && !off('write'),
      send: binding.ops.send === true && !off('send'),
    });
    return freeze({
      gwAccount, binding, meta, ops, policy: policyForBinding(model, account, 'mail'),
      app: freeze({ id: appId, provider: app.provider, clientId: app.clientId, authority: app.authority }),
    });
  } catch {
    return 'binding_unavailable';
  }
}

/**
 * The abilities one call of `tool` on `account` may use at the provider (see the section's header), computed from the
 * call and the binding's switches and effective policy as the request's configuration holds them NOW; never from the
 * connector or the stored sign-in. A read tool, an unknown tool, an account without a REST mail binding or a binding
 * whose policy cannot be resolved: none. Never throws.
 */
export function restCallAbilities(deps: Pick<AppDeps, 'env' | 'cfg'>, tool: RestMailTool, account: string): VaultAbilities {
  if (typeof tool !== 'string' || !setHas(REST_WRITE_SET, tool)) return NO_ABILITIES;
  const b = restBindingOf(deps, account);
  if (typeof b === 'string' || b.policy === null) return NO_ABILITIES;
  const p = b.policy;
  if (tool === 'mail_send') {
    const write = b.ops.send && p.readOnly !== true;
    return freeze({ write, send: write && p.draftOnly !== true });
  }
  return freeze({ write: b.ops.write && p.readOnly !== true, send: false });
}

/**
 * Opens the token vault of `account` for one call of `tool` (where the entry used to call openVault, so its refusals
 * come first as they always did): the binding's app, and exactly restCallAbilities(deps, tool, account). An unknown tool
 * or an account without a REST mail binding → bare disabled; a binding whose app is not a usable panel app → one
 * `internal_error` line {cid, tool, reason: 'app_unavailable'} and a bare internal; then openRestVault's own refusals
 * (account_not_linked, relink_required, insufficient_scope, state_unavailable).
 */
export async function openRestMailVault(deps: AppDeps, sctx: ServiceContext, tool: RestMailTool, account: string): Promise<RestVault> {
  if (typeof tool !== 'string' || (!setHas(REST_READ_SET, tool) && !setHas(REST_WRITE_SET, tool))) throw new BridgeError('disabled');
  const b = restBindingOf(deps, account);
  if (b === 'binding_unavailable') throw new BridgeError('disabled');
  if (b === 'app_unavailable') {
    sctx.log.error('internal_error', { cid: sctx.correlationId, tool, reason: 'app_unavailable' });
    throw new BridgeError('internal');
  }
  return openRestVault(deps, sctx, { account, app: b.app }, restCallAbilities(deps, tool, account));
}

// ---------------------------------------------------------------------------------------------------------------------
// The call

export interface RestMailCallSpec {
  /** The tool (log lines; its abilities). */
  readonly tool: RestMailTool;
  /** The panel account. */
  readonly account: string;
  /** The vault openRestMailVault opened for THIS tool and account in this request. */
  readonly api: RestVault;
  /** mail_update, mail_draft, mail_send (required): the binding's effective policy the entry resolved
   *  (requireBindingPolicy(deps, 'mail', account)); the call context reads this very object. Read tools: absent. */
  readonly policy?: CallPolicy;
}

/** A category operation of a REST call: the call context, the checked connector and what the core says of the binding. */
export type RestMailOperation<T> = (ctx: CallContext<MailCapability>, conn: Checked<MailConnector>, rest: MailRestBinding) => Promise<T>;

/** The spec's parts, each read once (step 1). */
interface RestCall {
  readonly tool: RestMailTool;
  readonly kind: 'read' | 'write';
  readonly account: string;
  readonly api: RestVault;
  readonly request: BearerTransport['request'];
  readonly address: string | null;
  readonly vaultKind: unknown;
  readonly vaultAccount: unknown;
  readonly abilities: VaultAbilities;
  readonly policy: CallPolicy | undefined;
}

/** Step 1: the spec's parts; anything else → bare internal (no line, no I/O). */
function restCallOf(spec: unknown, fn: unknown): RestCall {
  const refused = (): never => { throw new BridgeError('internal'); };
  if (typeof spec !== 'object' || spec === null || typeof fn !== 'function') return refused();
  const tool = ownData(spec, 'tool');
  const account = ownData(spec, 'account');
  const api = ownData(spec, 'api');
  const policy = ownData(spec, 'policy');
  if (typeof tool !== 'string' || (!setHas(REST_READ_SET, tool) && !setHas(REST_WRITE_SET, tool))) return refused();
  if (typeof account !== 'string' || !regExpTest(ACCOUNT_ID_RE, account)) return refused();
  if (typeof api !== 'object' || api === null) return refused();
  const write = setHas(REST_WRITE_SET, tool);
  if (write && (typeof policy !== 'object' || policy === null)) throw internal('policy_unavailable');
  const request = ownData(api, 'request');
  if (typeof request !== 'function') return refused();
  const address = ownData(api, 'address');
  // The vault's abilities are an accessor of the core's own vault object (its current pin, a fresh copy per read).
  let abilities: VaultAbilities;
  try {
    const a = (api as RestVault).abilities as unknown;
    if (typeof a !== 'object' || a === null) return refused();
    const w = (a as { write?: unknown }).write;
    const s = (a as { send?: unknown }).send;
    if (typeof w !== 'boolean' || typeof s !== 'boolean') return refused();
    abilities = freeze({ write: w, send: s });
  } catch {
    return refused();
  }
  return freeze({
    tool: tool as RestMailTool, kind: write ? 'write' as const : 'read' as const, account, api: api as RestVault,
    request: request as BearerTransport['request'], address: typeof address === 'string' ? address : null,
    vaultKind: ownData(api, 'kind'), vaultAccount: ownData(api, 'account'), abilities,
    policy: write ? (policy as CallPolicy) : undefined,
  });
}

interface RestWiring {
  readonly rb: RestBinding;
  readonly manifest: AnyConnectorManifest;
  readonly decl: ConnectorManifestDecl;
  readonly checker: BoundChecker;
  /** The bound checker's entry host of the declaration's one bearer endpoint. */
  readonly host: string;
  readonly baseCaps: readonly MailCapability[];
  readonly create: (h: ConnectorHandles<unknown>) => unknown;
  readonly capabilities: (h: ConnectorHandles<unknown>) => unknown;
  /** The abilities this call may use (restCallAbilities, computed again here). */
  readonly allowed: VaultAbilities;
}

/** The bound checker's entry host of the declaration's one bearer endpoint, or null (no such endpoint, or several). */
function restBearerHost(decl: ConnectorManifestDecl, checker: BoundChecker): string | null {
  try {
    let endpoint: string | null = null;
    for (const ep of decl.egress.http ?? []) {
      if (ep.auth !== 'bearer') continue;
      if (endpoint !== null) return null;
      endpoint = ep.name;
    }
    if (endpoint === null) return null;
    const hosts = boundHosts(checker);
    const entry = hosts === null ? undefined : hosts.endpoints[endpoint]?.entry;
    return typeof entry === 'string' && entry !== '' ? entry : null;
  } catch {
    return null;
  }
}

/** Step 2: the wiring (no storage call, no egress); a failure is one `internal_error` line and a bare internal. */
function restWiring(deps: AppDeps, sctx: ServiceContext, call: RestCall): RestWiring {
  const tool = call.tool;
  const fail = (reason: string, f: LogFields = {}): never => {
    sctx.log.error('internal_error', { cid: sctx.correlationId, tool, reason, ...f });
    throw new BridgeError('internal');
  };
  const rb = restBindingOf(deps, call.account);
  if (typeof rb === 'string') return fail(rb);
  const id = rb.binding.connector as string;
  // The vault must be the one opened for this account at its provider, with no ability beyond this call's.
  if (call.vaultAccount !== call.account || call.vaultKind !== rb.meta.kind || KIND_OF[rb.app.provider] !== rb.meta.kind) {
    return fail('vault_mismatch', { connector: id });
  }
  const allowed = restCallAbilities(deps, tool, call.account);
  if ((call.abilities.write && !allowed.write) || (call.abilities.send && !allowed.send)) return fail('abilities_exceeded', { connector: id });
  // A write call needs the vault opened for it: a vault opened for a read tool (no write ability) is not one.
  if (call.kind === 'write' && call.abilities.write !== allowed.write) return fail('abilities_mismatch', { connector: id });
  const manifest = manifestFor(id);
  if (manifest === undefined || typeof manifest !== 'object' || manifest === null) return fail('connector_unavailable', { connector: id });
  const decl = ownData(manifest, 'decl');
  const create = ownData(manifest, 'create');
  const capabilities = ownData(manifest, 'capabilities');
  if (typeof decl !== 'object' || decl === null || typeof create !== 'function' || typeof capabilities !== 'function') {
    return fail('connector_malformed', { connector: id });
  }
  const d = decl as ConnectorManifestDecl;
  if (d.id !== id || d.category !== 'mail' || oauthProviderOf(d) !== rb.meta.provider) return fail('connector_mismatch', { connector: id });
  let hostname = '';
  try {
    hostname = typeof deps.cfg.hostname === 'string' ? deps.cfg.hostname : '';
  } catch {
    hostname = '';
  }
  const compiled = compiledFor(d, hostname);
  if (!compiled.ok) return fail('checker_unavailable', { connector: id, code: compiled.problems[0]?.code ?? 'declaration_malformed' });
  const bound = bindSettings(compiled.manifest, rb.binding.settings);
  if (!bound.ok) return fail('checker_unavailable', { connector: id, code: bound.problems[0]?.code ?? 'checker_unknown' });
  const host = restBearerHost(d, bound.checker);
  if (host === null) return fail('connector_mismatch', { connector: id });
  const baseCaps: MailCapability[] = [];
  for (const c of d.baseCapabilities) {
    if (typeof c !== 'string' || !setHas(MAIL_CAPABILITY_SET, c)) return fail('capabilities_invalid', { connector: id });
    baseCaps.push(c as MailCapability);
  }
  return freeze({
    rb, manifest, decl: d, checker: bound.checker, host, baseCaps: freeze(baseCaps), allowed,
    create: create as RestWiring['create'], capabilities: capabilities as RestWiring['capabilities'],
  });
}

/** The most draft-mode messages and thread references the call state hands an inspection (the inspector's own bound). */
const MAX_CALL_RECORDS = 16;

/** The call state of a REST call (step 4): NO_CALL_STATE's members (no decision, no snapshot, no composed hashes; the
 *  destinations the category recorded as `resolved`, S2 C-4; written out here because the inspectors module is value-imported only by the handles and the DAV call
 *  entry, a pinned reach rule), plus the call's draft-mode messages (fresh private copies on every read) and its thread
 *  references. */
function restCallState(reg: CallRegistry): RestCallStateView {
  return freeze({
    outbound: freeze(() => null),
    snapshot: freeze(() => null),
    // S2 (finding C-4): the destinations and the messages the category recorded (ctx.recordWriteTargets), fresh copies.
    // `targets` is ALWAYS present here, so the write inspectors apply the write-target rules on every REST call.
    resolved: freeze((): readonly string[] => freeze([...reg.resolved])),
    targets: freeze((): readonly string[] => freeze([...reg.targets])),
    composed: freeze((): readonly string[] => freeze([])),
    composedDrafts: freeze((): readonly Uint8Array[] => {
      const out: Uint8Array[] = [];
      for (const c of reg.composed) {
        if (c.mode !== 'draft' || out.length >= MAX_CALL_RECORDS) continue;
        const copy = copyGenuineBytes(c.bytes);
        if (copy !== null) out.push(copy);
      }
      return freeze(out);
    }),
    threadRefs: freeze((): readonly string[] => freeze([...reg.threads])),
  });
}

/** mail_send when the vault cannot submit (the stored sign-in lacks the send scope): the policy made draft-only, so every
 *  send becomes a draft (an empty allowlist, as EffectivePolicy has under draft-only). */
function draftOnlyPolicy(p: CallPolicy): CallPolicy {
  return freeze({
    readOnly: p.readOnly, draftOnly: true, allowlist: freeze({ set: freeze(newSet<string>()), invalid: p.allowlist.invalid }), caps: p.caps,
  });
}

/**
 * Runs one mail tool call of a REST account: `fn` with the call context, the checked connector of the account's
 * connector and the binding's facts, behind handles that enforce its declaration over the vault's raw request (see the
 * section's header). A write tool whose computed write ability is false is refused here, before any request: the
 * binding is read-only (disabled{read_only}) or its switch is off (bare disabled). Errors of the wiring, the context and
 * `fn` propagate unchanged; what the connector throws is sanitized first (an error the core raised below it passes by
 * identity).
 */
export async function runRestMailCall<T>(deps: AppDeps, sctx: ServiceContext, spec: RestMailCallSpec, fn: RestMailOperation<T>): Promise<T> {
  const call = restCallOf(spec, fn);
  const w = restWiring(deps, sctx, call);
  if (call.kind === 'write' && !w.allowed.write) {
    throw w.rb.policy !== null && w.rb.policy.readOnly ? new BridgeError('disabled', { reason: 'read_only' }) : new BridgeError('disabled');
  }
  const meta = w.rb.meta;
  const recorder = httpCoreErrors();
  const api = call.api;
  const request = call.request;
  const send: BearerTransport['request'] = (path, o) => apply(request, api, [path, o]) as ReturnType<BearerTransport['request']>;
  const bearer: BearerTransport = freeze({ host: w.host, request: recorder.wrap(send) });
  const sink: ConnectorLogSink = { log: sctx.log, correlationId: sctx.correlationId, tool: call.tool };
  const errors = connectorErrors(sink, w.decl, recorder.coreError, linkedCoreDetailRules);
  const registry = newRegistry();
  const address = call.address === null ? null : normalizeAddress(call.address);
  // mail_send whose vault cannot submit: draft-only for this call (the send becomes a draft).
  const policy = call.policy !== undefined && call.tool === 'mail_send' && !call.abilities.send ? draftOnlyPolicy(call.policy) : call.policy;
  const recipe = w.decl.send === meta.recipe ? meta.recipe : null;
  const budget = expansionBudget();
  // S2 (finding C-2): ONE write gate for the call, entered by the checked connector for update and saveDraft and consulted
  // by the handles, so a write route is sent only from inside a write-declared method; and the tool's own write routes.
  // A read call gets neither (its write routes are refused by the handles already; nothing of a read call changes).
  const writes = createWriteGate();
  const writeRules = call.kind === 'write'
    ? { writeRoutes: restWriteRoutes(w.decl.id, call.tool), writeGate: freeze({ isOpen: freeze((): boolean => writes.isOpen()) }) }
    : {};
  let instance: ConnectorInstance<unknown> | null = null;
  let checked: CheckedMailConnector | null = null;
  let context: ContextHandle | null = null;
  try {
    instance = createConnectorHandles<unknown>({
      decl: w.decl,
      checker: w.checker,
      account: { id: call.account, address: call.address, selfAddresses: [], timeZone: deps.cfg.timeZone },
      writable: call.kind === 'write'
        ? w.allowed.write && call.abilities.write
        : w.rb.policy !== null && w.rb.policy.readOnly !== true && (w.rb.ops.write || w.rb.ops.send),
      callKind: call.kind,
      settings: w.rb.binding.settings,
      transports: { bearer },
      cache: cachePort(deps),
      log: sctx.log,
      correlationId: sctx.correlationId,
      now: () => Date.now(),
      deadlineAt: sctx.deadlineAt,
      signal: sctx.signal,
      budget,
      call: restCallState(registry),
      recordError: recorder.record,
      ...writeRules,
    });
    let made: unknown;
    try {
      made = apply(w.create, w.manifest, [instance.handles]);
    } catch (e) {
      throw errors.sanitize(e, 'create');
    }
    checked = checkedMailConnector({
      connector: made, methods: CATEGORIES.mail.connectorMethods, decl: w.decl, kind: call.kind, baseCapabilities: w.baseCaps,
      ...sink, coreError: recorder.coreError, writes, coreDetailRules: linkedCoreDetailRules,
      onThreadRef: (ref: string): void => {
        if (registry.threads.length < MAX_CALL_RECORDS && !registry.threads.includes(ref)) registry.threads.push(ref);
      },
    });
    const input: ContextInput = {
      tool: call.tool, kind: call.kind, policy, accountId: call.account, label: w.rb.gwAccount.label, tags: w.rb.binding.tags,
      baseCaps: w.baseCaps, manifest: w.manifest, capabilities: w.capabilities, recipe,
      threadRefOk: (v: unknown): boolean => v === ABSENT || v === undefined || v === null
        || (recipe === 'gmail-send' && typeof v === 'string' && registry.threads.includes(v)),
      submit: (s): Promise<SendOutcome> => {
        if (recipe === null) throw new BridgeError('internal');
        return submitRest(api, recipe, { bytes: s.message, messageIdHeader: s.entry.messageIdHeader }, s.threadRef);
      },
      // S2 (finding C-1): both REST recipes take the recipients from the To, Cc and Bcc headers (and remove Bcc before
      // delivery), so the send form keeps its Bcc header; the bytes submitted are still exactly the composed send-mode
      // message the gate decided on (same envelope), and only the core recipe ever receives them.
      sendBccHeader: recipe === 'graph-sendmail' || recipe === 'gmail-send',
    };
    context = callContext(deps, sctx, input, { handles: instance.handles, budget, address, errors, registry });
    const rest: MailRestBinding = freeze({ upstream: meta.upstream, sentCopy: w.decl.sentCopy === 'server' ? 'server' : 'client' });
    const given = mailConnectorFor(checked.conn, deps.mailFilter, {
      account: call.account, connector: w.decl.id as MailFilterConnectorId, tool: call.tool, sctx, log: sctx.log,
      labels: w.baseCaps.includes('mail.containers.labels'), requestsPerCall: w.decl.limits.requestsPerCall,
    });
    try {
      return await fn(context.ctx, given, rest);
    } finally {
      const ending = endMailFilter(given);
      if (ending !== undefined) await ending;
    }
  } finally {
    context?.end();
    checked?.end();
    instance?.end();
    recorder.end();
  }
}

