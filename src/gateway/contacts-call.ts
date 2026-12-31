// The call entry of a contacts call (GATEWAY-CONTRACTS C§2.2, C§2.3, C§24). Core. The contacts service facade
// (src/contacts/service.ts) calls `runContactsCall` once per tool call, after it checked the family, validated the
// input and resolved the write policy, exactly where the old service made its first CardDAV or storage call.
// Value-imported by src/contacts/service.ts only. "The old service" in this file is src/contacts/service.ts as it was at
// commit 60195b3, before it became the facade; that version is kept as the test oracle test/oracle/contacts-service-head.ts.
//
//   runContactsCall(deps, sctx, { tool, kind, policy?, dav, backupTarget? }, (ctx, conn) => operation(ctx, conn, …))
//
// Steps 1 to 5 are the shared DAV call wiring (src/gateway/dav-call.ts, the one calendar-call.ts uses): the spec read
// once (one of the four contacts tools with its kind), the wiring from a fixed table (the legacy account `icloud` → the
// connector `icloud-contacts`, CONTACTS_CONNECTORS; the contacts category; the contacts capability vocabulary), the fresh
// call state, recorder and handles (the basic transport `{ service: 'carddav', davFetch }`; the account cache port with
// the legacy key `dav:carddav`; `davLegacy`, today's three request spellings and today's `card_href_skipped` and
// `etag_lookup_failed` lines), the connector and the checked connector (the contacts method table, the contacts
// capability vocabulary, ContactsConnectorErrorDto), then fn(ctx, conn), its errors propagating unchanged, and in
// `finally` the context, the checked connector, the handle instance and the recorder ended in that order.
//
// THE CALL CONTEXT (ContactsCallContext; not mail's CallContext nor the calendar's). Its storage calls are the old
// service's, made the way it made them: the quota and the backup directly on the state stub, the card index through the
// account-state helpers (cardIndexGetFor / cardIndexApplyFor), so a missing method and every failure behave exactly as
// they did there. Every member refuses once the call ended (internal{session_closed}); quota and backup also refuse in a
// read call (internal{read_session}).
//
// TEST SEAM: __setContactsConnectorsForTest(table) overlays connector manifests by id; inert outside test mode (the guarded
// pattern of src/app.ts and src/gateway/call-context.ts, pinned by test/security/source-scan.test.ts).
import { CONTACTS_CAPABILITIES, ContactsConnectorErrorDto, type ContactsConnector } from '../categories/contacts/dto';
import { CONTACTS_CONNECTOR_METHODS } from '../categories/contacts/module';
import type { DailyCap } from '../core/config';
import type { AppDeps, ServiceContext } from '../core/context';
import { BridgeError } from '../core/errors';
import { decodePathId } from '../core/ids';
import { freeze, hasOwnProperty } from '../core/intrinsics';
import { LIMITS } from '../core/limits';
import type { EffectivePolicy } from '../core/policy';
import type { CardIndexEntry } from '../core/state';
import type { DavClient } from '../protocols/dav/client';
import { cardIndexApplyFor, cardIndexGetFor } from './account-state';
import type { AccountId, AnyConnectorManifest, Checked, InternalReason, RecordedSnapshot, ToolLog } from './contract';
import { createToolLog, type DavCall, type DavCallCategory, type DavContextHandle, runDavCall } from './dav-call';
import type { CallStateWriter } from './inspect';
import { chargeQuota } from './quotas';
import { connectorManifest } from './registry';

/** The four contacts tools, by their published names. */
export type ContactsTool = 'contacts_search' | 'contacts_get' | 'contacts_upsert' | 'contacts_delete';

export interface ContactsCallSpec {
  /** The tool (log lines). */
  readonly tool: ContactsTool;
  /** D6b: the account the call acts for (the call's target binding). Absent: today's `icloud`. */
  readonly account?: AccountId;
  /** 'read' for contacts_search and contacts_get; 'write' for contacts_upsert and contacts_delete (any other pairing is
   *  refused; a write-op connector method in a read call is refused, internal{read_session}). */
  readonly kind: 'read' | 'write';
  /** The binding's effective policy the facade resolved (its memoized writePolicy()): required for a write call (refused
   *  without it, internal{policy_unavailable}, before any I/O); absent for a read call. */
  readonly policy?: EffectivePolicy;
  /** The facade's per-instance DAV client (service 'carddav'); the handles reach the network only through its `send`. */
  readonly dav: DavClient;
  /** The client's `c1.` contact id, stored as today's putBackup target (update, delete); checked against the snapshot's
   *  request path by ctx.backup. */
  readonly backupTarget?: string;
}

/**
 * What a contacts operation receives besides the checked connector.
 */
export interface ContactsCallContext {
  /** D6a: the call's log (contract ToolLog): `line` writes the lines the operations wrote through the service logger
   *  before D6a (ContactsOpsTrace), byte for byte (`card_too_large` with `cid: false`); nothing once the call has
   *  ended. Allowed in a read call. */
  readonly log: ToolLog;
  /**
   * One unit of a daily cap: the old service's consume(key, limit) verbatim. `limit` null → counted with the state's
   * countQuota(key, 1), a failure only logged (`quota` warn line {cid, reason: key, decision: 'count_failed', errName})
   * and never blocking; a number → the state's consumeQuota(key, 1, limit, 'utc-day'), whatever it throws propagating
   * UNCHANGED (the facade's guarded() maps it, as before), and a refusal writes one `quota` warn line {cid, reason: key,
   * count} and raises daily_cap_reached{limit}. Refused in a read call (internal{read_session}).
   */
  quota(key: 'contact-writes' | 'deletes', limit: DailyCap): Promise<void>;
  /** The snapshot the handles recorded in this call (the last GET on `card-get`), or null. */
  snapshotOf(): RecordedSnapshot | null;
  /** That snapshot's body as text: the EXACT string the transport returned (never a connector's return value), or null
   *  without a snapshot. An empty successful body gives the empty string. */
  snapshotText(): string | null;
  /**
   * Stores this call's snapshot as the backup, then marks it backed up (SEC-47, SEC-108): no snapshot →
   * internal{snapshot_missing}; `decodePathId('c1', spec.backupTarget)` must equal `snapshotOf().path`, raw and byte for
   * byte, else the bare internal error; then the old backup() exactly: over LIMITS.maxBackupChars →
   * too_large{backup_too_large, limit}; state.putBackup({cid, kind: 'contact', target, op, body}), a failure one
   * `internal_error` line {cid, upstream: 'carddav', reason: 'backup_failed'} and internal{backup_failed}. The body is
   * snapshotText(), the target the spec's backupTarget as given. Only once the write RESOLVED is the snapshot marked.
   * Answers the backup id. Refused in a read call (internal{read_session}).
   */
  backup(op: 'update' | 'delete'): Promise<number>;
  /** The stored card index of an address book (cardIndexGetFor(state, 'icloud', collection)); allowed in a read call. */
  indexGet(collection: string): Promise<CardIndexEntry[]>;
  /** Applies index upserts and deletions to an address book (cardIndexApplyFor(state, 'icloud', collection, upserts,
   *  deletes)); allowed in a read call. */
  indexApply(collection: string, upserts: CardIndexEntry[], deletes: string[]): Promise<void>;
  /** The clock the old service used (deps.now()), epoch ms. */
  now(): number;
}

/** A category operation: it receives the contacts call context and the checked connector and returns the tool's result. */
export type ContactsOperation<T> = (ctx: ContactsCallContext, conn: Checked<ContactsConnector>) => Promise<T>;

/** Account → its contacts connector. Fixed: today's contacts tools serve the legacy account only. */
export const CONTACTS_CONNECTORS: Readonly<{ icloud: 'icloud-contacts' }> = freeze({ icloud: 'icloud-contacts' } as const);

/** The kind of each tool: the call kind the facade must pass with it. */
const TOOL_KINDS: Readonly<Record<ContactsTool, 'read' | 'write'>> = freeze({
  contacts_search: 'read',
  contacts_get: 'read',
  contacts_upsert: 'write',
  contacts_delete: 'write',
} as const);

/** The contacts category, as the shared DAV call wiring takes it (src/gateway/dav-call.ts, steps 1 to 5). */
const CONTACTS_CATEGORY: DavCallCategory<ContactsTool> = freeze({
  category: 'contacts' as const,
  service: 'carddav' as const,
  connectors: CONTACTS_CONNECTORS,
  tools: TOOL_KINDS,
  methods: CONTACTS_CONNECTOR_METHODS,
  capabilities: CONTACTS_CAPABILITIES,
  errorDto: ContactsConnectorErrorDto,
  manifestFor: (id: string) => manifestFor(id),
});

const internal = (reason: InternalReason): BridgeError => new BridgeError('internal', { reason });

/**
 * Runs one contacts tool call: `fn` with the contacts call context and the checked connector of the account's connector
 * (see the header). Errors raised below the connector reach `fn` by identity; what connector code throws is rebuilt from
 * the closed contacts vocabulary (or is the bare internal error); errors of the call context and of `fn` propagate
 * unchanged.
 */
export async function runContactsCall<T>(deps: AppDeps, sctx: ServiceContext, spec: ContactsCallSpec, fn: ContactsOperation<T>): Promise<T> {
  return runDavCall<ContactsTool, ContactsCallContext, ContactsConnector, T>(deps, sctx, CONTACTS_CATEGORY, spec, fn,
    (call, state) => contactsCallContext(deps, sctx, call, state));
}

// =====================================================================================================================
// The context

/** The path a client's `c1.` id names, or null when it does not decode. */
function cardPathOf(id: string): string | null {
  try {
    return decodePathId('c1', id);
  } catch {
    return null;
  }
}

function contactsCallContext(deps: AppDeps, sctx: ServiceContext, call: DavCall<ContactsTool>, state: CallStateWriter): DavContextHandle<ContactsCallContext> {
  const store = deps.state;
  const log = sctx.log;
  const cid = sctx.correlationId;
  const write = call.kind === 'write';
  let ended = false;
  const live = (): void => {
    if (ended) throw internal('session_closed');
  };
  /** A member that charges or stores a backup: never in a read call. */
  const writing = (): void => {
    live();
    if (!write) throw internal('read_session');
  };

  const ctx: ContactsCallContext = freeze({
    log: createToolLog(log, cid, () => ended),

    quota: freeze(async (key: 'contact-writes' | 'deletes', limit: DailyCap): Promise<void> => {
      writing();
      if (key !== 'contact-writes' && key !== 'deletes') throw new BridgeError('internal');
      // D6b: through the shared charge (src/gateway/quotas.ts chargeQuota); the call's account decides the storage key (the
      // bare key for `icloud`, today's). A cap on the account's own scope alone is today's single-key call, with `limit` (the
      // tightest cap the caller read) as that cap; a policy with a shared cap (S5a: any other scope) or caps on two or more
      // scopes for this action is handed over whole and charged in one consumeQuotas call. Surface 'contacts' keeps today's
      // failure surfacing for the single key: whatever consumeQuota threw propagates unchanged, with no log line.
      const policy = call.policy;
      const mine = policy === null ? [] : policy.caps.filter((c) => c.action === key);
      const whole = mine.length >= 2 || mine.some((c) => c.scope !== `account:${call.account}`);
      const charged = policy !== null && whole ? policy : { caps: limit === null ? [] : [{ scope: `account:${call.account}` as const, action: key, limit }] };
      await chargeQuota(store, charged, call.account, key, 1, {}, { log, cid, surface: 'contacts' });
    }),

    snapshotOf: freeze((): RecordedSnapshot | null => {
      live();
      const s = state.snapshot();
      return s === null ? null : s.recorded;
    }),

    snapshotText: freeze((): string | null => {
      live();
      return state.snapshotText();
    }),

    backup: freeze(async (op: 'update' | 'delete'): Promise<number> => {
      writing();
      if (op !== 'update' && op !== 'delete') throw new BridgeError('internal');
      const s = state.snapshot();
      if (s === null) throw internal('snapshot_missing');
      const target = call.backupTarget;
      if (target === null || cardPathOf(target) !== s.recorded.path) throw new BridgeError('internal');
      // Reading the text names the reading the mark below goes to: this one, unless another snapshot is recorded before
      // the backup write resolved (then nothing is marked).
      const body = state.snapshotText();
      if (body === null) throw internal('snapshot_missing');
      // The old service's backup(id, op, body), statement by statement.
      if (body.length > LIMITS.maxBackupChars) throw new BridgeError('too_large', { reason: 'backup_too_large', limit: LIMITS.maxBackupChars });
      let id: number;
      try {
        // S5a: the account of a backup that is not iCloud's (the state stores none for `icloud`, today's row).
        id = await store.putBackup({ cid, kind: 'contact', target, op, body, ...(call.account === 'icloud' ? {} : { account: call.account }) });
      } catch {
        log.error('internal_error', { cid, upstream: 'carddav', reason: 'backup_failed' });
        throw new BridgeError('internal', { reason: 'backup_failed' });
      }
      // Only now, the backup write having resolved, may an overwrite or a delete of this reading be sent (SEC-108).
      state.markBackedUp();
      return id;
    }),

    indexGet: freeze(async (collection: string): Promise<CardIndexEntry[]> => {
      live();
      return cardIndexGetFor(store, call.account, collection);
    }),

    indexApply: freeze(async (collection: string, upserts: CardIndexEntry[], deletes: string[]): Promise<void> => {
      live();
      await cardIndexApplyFor(store, call.account, collection, upserts, deletes);
    }),

    now: freeze((): number => {
      live();
      return deps.now();
    }),
  });

  return freeze({ ctx, end: freeze((): void => { ended = true; }) });
}

// =====================================================================================================================
// The test seam (inert outside test mode)

/** Test mode (Vite/Vitest set `import.meta.env.MODE`; the wrangler bundle leaves it undefined). Same check as app.ts. */
function isTestMode(): boolean {
  return (import.meta as { env?: { MODE?: string } }).env?.MODE === 'test';
}

/** Tests only: manifests that take precedence over CONNECTORS, by connector id. */
let connectorsForTest: Readonly<Record<string, AnyConnectorManifest>> | null = null;

/**
 * Test hook: runContactsCall takes connector `id`'s manifest from `table` when it has that own key (any other id still
 * comes from CONNECTORS); null restores the registry. Inert outside test mode (it neither sets nor is read), so a deployed
 * Worker always uses the CONNECTORS table. Never call this from src/.
 */
export function __setContactsConnectorsForTest(table: Readonly<Record<string, AnyConnectorManifest>> | null): void {
  if (!isTestMode()) return;
  connectorsForTest = table;
}

function manifestFor(id: string): AnyConnectorManifest | undefined {
  const overlay = isTestMode() ? connectorsForTest : null;
  if (overlay !== null && typeof id === 'string' && hasOwnProperty(overlay, id)) return overlay[id];
  return connectorManifest(id);
}
