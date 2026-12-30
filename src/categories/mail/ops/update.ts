// The mail_update operation without `remove` (D4c-mail plan §1.2, §2.1 rule 1, §2.3, §2.6, §2.7): the old mail service's
// runUpdate (src/mail/service.ts at commit 20dd784, :545-591) moved over the checked mail connector and the call context.
// CATEGORY code: policy, gates, quotas and the shape of that service's result live here; every provider command lives in
// the connector's `update` (the old service's updateGroup and its group loop). Nothing here touches the Durable Object or
// the wire itself: the call context charges the quotas and the connector sends the commands, in exactly the old service's
// order. That version of the service is kept as the test oracle test/oracle/mail-service-head.ts.
//
// In order, before any write (the old service's order, line numbers of src/mail/service.ts at commit 20dd784):
//  1. the destination: `trash` → the Trash role container, `moveTo` → the container the reference names (errors name
//     `moveTo`), none for a flag change (:546-548);
//  2. a destination that is protected (Drafts or Sent, by role or role hint: hooks.ts isProtectedFolder) → the gate log
//     line and gate_refused{protected_folder, field 'trash' or 'moveTo', hint} (:549, refuseProtectedDestination);
//  3. when some id's container differs from the destination (compared by container local id, which is the old
//     service's sameFolder: src/protocols/imap/local-id.ts), the call's live capabilities must hold mail.update.move, else
//     unsupported{move_unavailable} (:551-554);
//  4. the messages that will land in Trash (`trash`, or a destination that is a Trash folder: hooks.ts isTrashFolder),
//     not counting those already there (:555-558);
//  5. the mail-updates quota for every id, then the mail-trash quota for those, with the trash cap's reason and hint
//     (:559-563);
//  6. ONE connector update of every id, the destination passed as `moveTo` (:565-582);
//  7. the connector's per-id results mapped back to the old service's items in INPUT order (a missing one is `internal`), and when
//     nothing succeeded: outcome_unknown{ids} if any id's outcome is unknown, else the connector's first fatal error
//     (:583-590).
// The helpers are exported for the `remove` operation, which differs only in how each source container's destination is
// decided and in the extra result fields.
//
// S2, REST bindings (a trailing `rest`, MailRestBinding, from the core; absent = iCloud, unchanged): the ids are the
// provider's legacy REST ids (`mo1.` / `mg1.`), decoded here; a REST id names no source container, so a destination is
// passed as `moveTo` (never per-source destinations), every id with a destination counts as moving out, and the new ids
// are given back in the same legacy form (Graph: the id the move answered with; Gmail: the id itself).
import { BridgeError, type SafeDetail } from '../../../core/errors';
import { decodeGmailMessageId, decodeM365MessageId, encodeGmailMessageId, encodeM365MessageId, type MessageId } from '../../../core/ids';
import type { MailUpdateResult } from '../../../core/services';
import type { CallContext, Checked, LocalId, MailCapability } from '../../../gateway/contract';
import { mailboxLocalOfMessage, unpackMessageLocal } from '../../../protocols/imap/local-id';
import type { MailChange, MailConnector, MailContainerDto, MailErrorDto, MailUpdateOutcomeDto } from '../dto';
import { isProtectedFolder, isTrashFolder } from '../hooks';
import { resolveMailFolderRef, type MailFolderRef } from './folders';

// =====================================================================================================================
// The old service's texts (the same strings src/mail/service.ts exported at 20dd784; the facade now re-exports these;
// test/unit/categories/mail/ops-update.test.ts pins them against the test oracle)

/** gate_refused{protected_folder}'s hint (the old service's PROTECTED_FOLDER_HINT). */
export const PROTECTED_FOLDER_HINT = 'Messages cannot be moved into Drafts or Sent: the owner sends what is in Drafts, so only '
  + 'drafts the bridge writes itself (mail_draft, mail_send) may appear there. Moving messages out of those folders works.';
/** The trash cap's daily_cap_reached reason and hint (the old service's TRASH_CAP_REASON, TRASH_CAP_HINT). */
export const TRASH_CAP_REASON = 'daily_trash_cap';
export const TRASH_CAP_HINT = 'The owner has set a daily limit on moving messages to Trash and today\'s limit is reached, so nothing '
  + 'was moved. Marking or flagging messages and moving them to other folders still work. Tell the owner if more messages need '
  + 'to go to Trash today.';
/** The capability a move needs (IMAP: MOVE or UIDPLUS, from the session's cached CAPABILITY, no command). */
export const MOVE_CAPABILITY: MailCapability = 'mail.update.move';

// =====================================================================================================================
// Types

/** One validated message id as the facade's validator returns it (src/mail/service.ts MessageRef). */
export interface MailUpdateRef {
  readonly id: MessageId;
  readonly mailbox: string;
  readonly uidValidity: number;
  readonly uid: number;
}

/** Exactly what the facade's validator returns (src/mail/service.ts updateArg → UpdateArgs); the facade passes it unchanged. */
export interface MailUpdateArgs {
  readonly refs: readonly (MailUpdateRef | MailRestUpdateRef)[];
  readonly markRead?: boolean;
  readonly flagged?: boolean;
  readonly moveTo?: string;
  /**
   * D6b stage 2: `moveTo` as the tool layer classified it (a role, an exact mailbox name or a container local id). When present it
   * is resolved against a FRESH listing taken in this call, with no role interpretation of an exact name (D-FRESH, SEC-97), and
   * the protection of Drafts and Sent applies to the container it resolves to. Absent: `moveTo` is resolved as it always was.
   */
  readonly moveToRef?: MailFolderRef;
  readonly trash: boolean;
  readonly remove: boolean;
}

/**
 * S2: what a mail operation is told about a REST binding (a panel account signed in with Microsoft or Google), built by
 * the core from the connector's declaration (src/gateway/call-context.ts runRestMailCall) and handed to the operation as
 * its trailing argument. Absent: the iCloud binding (IMAP and SMTP, `m1.` ids, a client-side Sent copy), exactly as
 * before S2.
 */
export interface MailRestBinding {
  /** The provider: the `upstream` of the send path's log lines, the legacy id form (`mo1.` / `mg1.`), the archive hint. */
  readonly upstream: 'graph' | 'gmail';
  /** The declaration's sentCopy: 'server' (the provider files the Sent copy itself, so none is appended). */
  readonly sentCopy: 'client' | 'server';
}

/** S2: a REST message reference: the tool's legacy REST id (`mo1.` or `mg1.`, as the entry validated it), reported back
 *  unchanged in the results; the operation decodes it for the binding's provider. */
export interface MailRestUpdateRef {
  readonly id: string;
}

/** One item of the old service's result. */
export type MailUpdateItem = MailUpdateResult['results'][number];
/** The call context and the connector as the operations receive them. */
export type MailCallContext = CallContext<MailCapability>;
export type CheckedMailConnector = Checked<MailConnector>;
/** A checked connector whose optional `update` is present. */
export type UpdatableMailConnector = CheckedMailConnector & { readonly update: NonNullable<MailConnector['update']> };

/** What the protection, capability and trash tests read of a resolved destination container. */
export type MailDestination = Pick<MailContainerDto, 'local' | 'role' | 'roleHints'>;

/** One id of the call: the validated ref, the connector's message LocalId, and its SOURCE container's local id. */
export interface UpdateTarget {
  readonly ref: MailUpdateRef | MailRestUpdateRef;
  /** The tool's id without its `m1.` prefix (byte for byte: src/protocols/imap/local-id.ts). */
  readonly local: LocalId;
  /** The container local id of the mailbox the id names (mailboxLocalOfMessage): every spelling of INBOX shares one. */
  readonly source: string;
}

/** Where one id goes: its source container and its destination (null: it stays where it is). */
export interface PlannedMove {
  readonly source: string;
  readonly dest: MailDestination | null;
}

/** The input field a protected-destination refusal names. */
export type ProtectedField = 'moveTo' | 'trash' | 'remove';

/** S2: the source of every REST target (a REST id names no folder). Not a LocalId, so no container local equals it. */
export const REST_SOURCE = '';

// =====================================================================================================================
// Helpers (shared with the `remove` operation)

/** The checked connector with its `update` method, or unsupported{capability_missing} (an iCloud connector always has
 *  it; a provider without writes does not). Called before anything else, so nothing is resolved, charged or sent. */
export function requireUpdatable(conn: CheckedMailConnector): UpdatableMailConnector {
  if (conn.update === undefined) throw new BridgeError('unsupported', { reason: 'capability_missing' });
  return conn as UpdatableMailConnector;
}

/**
 * The ids as the connector sees them, in input order: the tool's id is `m1.` followed by the message local id, and the
 * source container is the local id of the mailbox the id spells. Pure. A ref that is not a well-formed iCloud message id
 * (which the facade's validator never lets through) is internal, before any call.
 * S2, a REST binding (`rest`): the id is the provider's legacy REST id (`mo1.` / `mg1.`), decoded for the provider (a
 * malformed one is internal, as above); a REST id names no source container, so every target's source is REST_SOURCE,
 * which no container local equals (a move always moves out, and a message already in Trash is counted as landing there).
 */
export function updateTargets(refs: readonly (MailUpdateRef | MailRestUpdateRef)[], rest?: MailRestBinding): UpdateTarget[] {
  if (rest !== undefined) {
    return refs.map((ref): UpdateTarget => {
      let local: string;
      try {
        local = rest.upstream === 'graph' ? decodeM365MessageId(ref.id, 'ids') : decodeGmailMessageId(ref.id, 'ids');
      } catch {
        throw new BridgeError('internal');
      }
      return { ref, local: local as LocalId, source: REST_SOURCE };
    });
  }
  const out: UpdateTarget[] = [];
  for (const ref of refs) {
    const id: unknown = ref.id;
    if (typeof id !== 'string' || id.slice(0, 3) !== 'm1.') throw new BridgeError('internal');
    const local = id.slice(3);
    const source = unpackMessageLocal(local) === null ? null : mailboxLocalOfMessage(local);
    if (source === null) throw new BridgeError('internal');
    out.push({ ref, local: local as LocalId, source });
  }
  return out;
}

/** The connector's id list (input order). */
export function localsOf(targets: readonly UpdateTarget[]): readonly LocalId[] {
  return Object.freeze(targets.map((t) => t.local));
}

/**
 * SEC-60 (review D-2): nothing may be moved INTO Drafts or Sent; a message planted there would be taken by the owner for
 * one the bridge wrote and sent past the allowlist. Decided on the RESOLVED container through its role and role hints
 * (hooks.ts isProtectedFolder: the old service's role folder, \Drafts/\Sent flag and standard-name tests). Logs its gate
 * line and throws its error with `field` ('trash' or 'moveTo' for an update, 'remove' for remove). Synchronous: the facts
 * were read when the container was resolved.
 */
export function refuseProtectedDestination(ctx: Pick<MailCallContext, 'log'>, dest: MailDestination, field: ProtectedField): void {
  if (!isProtectedFolder(dest)) return;
  ctx.log.event('gate', { reason: 'protected_folder' });
  throw new BridgeError('gate_refused', { reason: 'protected_folder', field, hint: PROTECTED_FOLDER_HINT });
}

/** True when the id really moves: it has a destination and that is not its own container (the old
 *  service's `!sameFolder(mailbox, dest)`; container local ids are equal exactly when sameFolder holds). */
export function movesOut(m: PlannedMove): boolean {
  return m.dest !== null && m.dest.local !== m.source;
}

/** One planned move per target, in input order, the destination chosen per source container by `destOf`. */
export function plannedMoves(targets: readonly UpdateTarget[], destOf: (source: string) => MailDestination | null): PlannedMove[] {
  return targets.map((t) => ({ source: t.source, dest: destOf(t.source) }));
}

/** When anything really moves, the call's live capabilities must hold mail.update.move, else
 *  unsupported{move_unavailable}. Asks the call context only when something moves (the old service made its check only then). */
export async function requireMoveCapability(ctx: Pick<MailCallContext, 'liveCapabilities'>, moves: readonly PlannedMove[]): Promise<void> {
  if (!moves.some(movesOut)) return;
  const caps = await ctx.liveCapabilities();
  if (!caps.has(MOVE_CAPABILITY)) throw new BridgeError('unsupported', { reason: 'move_unavailable' });
}

/** The ids that will land in Trash: they move (movesOut) and `intoTrash` says their destination counts (update:
 *  `trash`, or a Trash folder by role or hint; remove: the route to the Trash role container). */
export function countTrashLandings(moves: readonly PlannedMove[], intoTrash: (dest: MailDestination) => boolean): number {
  let n = 0;
  for (const m of moves) if (m.dest !== null && movesOut(m) && intoTrash(m.dest)) n++;
  return n;
}

/** All or nothing, before the first write: the general cap for every id, then (only when some id lands in Trash) the
 *  trash cap with its reason and hint. A refusal of the second leaves the first charged, as in the old service. */
export async function chargeUpdateQuotas(ctx: Pick<MailCallContext, 'quota'>, ids: number, toTrash: number): Promise<void> {
  await ctx.quota('mail-updates', ids);
  if (toTrash > 0) await ctx.quota('mail-trash', toTrash, { reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT });
}

/**
 * S2, REST bindings only (review finding C-4): records in the call state what THIS operation decided may change, the
 * messages it asks the connector to update and the destination container it resolved (null for a flag change), right
 * before the connector's update. The write inspectors then refuse a write to any other message or into any other
 * folder (a folder id the connector read on its own included). The iCloud path never calls it (no inspector there).
 */
export function recordRestTargets(ctx: Pick<MailCallContext, 'recordWriteTargets'>, targets: readonly UpdateTarget[], dest: MailDestination | null): void {
  if (typeof ctx.recordWriteTargets !== 'function') return;
  ctx.recordWriteTargets(Object.freeze({ messages: localsOf(targets), destination: dest === null ? null : dest.local }));
}

/** The flag part of the change (\Seen, \Flagged), only the keys the request set. */
export function flagChangeOf(req: Pick<MailUpdateArgs, 'markRead' | 'flagged'>): MailChange {
  return {
    ...(req.markRead !== undefined ? { markRead: req.markRead } : {}),
    ...(req.flagged !== undefined ? { flagged: req.flagged } : {}),
  };
}

/** The old service's newId of a moved message: `m1.` + the new local, null without one or when it is not a message local
 *  id (its messageIdOrNull answered null where encodeMessageId throws). */
function newIdOf(newLocal: string | null, rest?: MailRestBinding): MessageId | null {
  if (rest !== undefined) {
    // S2: Graph answers a move with the message's (immutable) id, Gmail keeps the id: the provider's legacy REST id.
    if (newLocal === null) return null;
    try {
      return rest.upstream === 'graph' ? encodeM365MessageId(newLocal) : encodeGmailMessageId(newLocal);
    } catch {
      return null;
    }
  }
  return newLocal !== null && unpackMessageLocal(newLocal) !== null ? `m1.${newLocal}` : null;
}

/** The old service's items, in INPUT order, from the connector's per-id results (matched by local; a result for an id
 *  not asked about is ignored; an id without a result is `internal`, as its `out.get(id) ?? internal`). */
export function mapUpdateResults(targets: readonly UpdateTarget[], outcome: Pick<MailUpdateOutcomeDto, 'results'>, rest?: MailRestBinding): MailUpdateItem[] {
  const byLocal = new Map<string, MailUpdateOutcomeDto['results'][number]>();
  for (const r of outcome.results) byLocal.set(r.local, r);
  return targets.map((t): MailUpdateItem => {
    const r = byLocal.get(t.local);
    if (r === undefined) return { id: t.ref.id, ok: false, newId: null, error: 'internal' };
    return r.ok
      ? { id: t.ref.id, ok: true, newId: newIdOf(r.newLocal, rest), error: null }
      : { id: t.ref.id, ok: false, newId: null, error: r.error ?? 'internal' };
  });
}

/** A BridgeError from an error the connector reported as data (its detail already sanitized by the DTO). */
export function errorFromDto(e: MailErrorDto): BridgeError {
  const d = e.detail;
  const detail: SafeDetail = {
    ...(d.field !== undefined ? { field: d.field } : {}),
    ...(d.reason !== undefined ? { reason: d.reason } : {}),
    ...(d.limit !== undefined ? { limit: d.limit } : {}),
    ...(d.retryAfterSec !== undefined ? { retryAfterSec: d.retryAfterSec } : {}),
    ...(d.hint !== undefined ? { hint: d.hint } : {}),
  };
  return new BridgeError(e.code, detail);
}

/** Nothing was confirmed: report the whole call as such, an ambiguous write first (SEC-38): outcome_unknown{ids} with
 *  every such id in input order; else the connector's FIRST fatal error; else (every id not_found or stale_id) the
 *  items stand. */
export function throwIfNothingSucceeded(items: readonly Pick<MailUpdateItem, 'id' | 'ok' | 'error'>[], firstFatal: MailErrorDto | null): void {
  if (items.some((x) => x.ok)) return;
  const unknown = items.filter((x) => x.error === 'outcome_unknown').map((x) => x.id);
  if (unknown.length > 0) throw new BridgeError('outcome_unknown', { ids: unknown });
  if (firstFatal !== null) throw errorFromDto(firstFatal);
}

// =====================================================================================================================
// The operation

/** Step 1: the destination container and the field a protection refusal names, or null for a flag change. */
async function resolveUpdateDestination(conn: CheckedMailConnector, req: MailUpdateArgs):
Promise<{ readonly container: MailContainerDto; readonly field: 'trash' | 'moveTo' } | null> {
  if (req.trash) return { container: await conn.resolveContainer({ role: 'trash' }), field: 'trash' };
  if (req.moveToRef !== undefined) return { container: await resolveMailFolderRef(conn, req.moveToRef, 'moveTo', { fresh: true }), field: 'moveTo' };
  if (req.moveTo !== undefined) return { container: await conn.resolveContainer({ ref: req.moveTo, field: 'moveTo' }), field: 'moveTo' };
  return null;
}

/**
 * mail_update without `remove`. `req` is the facade's validated request (src/mail/service.ts updateArg) with `remove`
 * false; the session is open. Returns the old service's result `{ results }`.
 */
export async function runMailUpdate(ctx: MailCallContext, conn: CheckedMailConnector, req: MailUpdateArgs, rest?: MailRestBinding): Promise<MailUpdateResult> {
  // `remove` has its own operation; the facade never sends it here (fail closed if it did).
  if (req.remove) throw new BridgeError('internal');
  const updatable = requireUpdatable(conn);
  const targets = updateTargets(req.refs, rest);
  const dest = await resolveUpdateDestination(conn, req);
  if (dest !== null) refuseProtectedDestination(ctx, dest.container, dest.field);
  const to: MailContainerDto | null = dest === null ? null : dest.container;
  const moves = plannedMoves(targets, () => to);
  await requireMoveCapability(ctx, moves);
  // Every message that would land in Trash (one not already there), by either route, counts against the trash cap.
  const toTrash = countTrashLandings(moves, (d) => req.trash || isTrashFolder(d));
  await chargeUpdateQuotas(ctx, targets.length, toTrash);
  const change: MailChange = { ...flagChangeOf(req), ...(to !== null ? { moveTo: { local: to.local } } : {}) };
  // S2: a REST call records its write targets for the inspectors (iCloud: nothing, unchanged).
  if (rest !== undefined) recordRestTargets(ctx, targets, to);
  const outcome = await updatable.update(localsOf(targets), change);
  const results = mapUpdateResults(targets, outcome, rest);
  throwIfNothingSucceeded(results, outcome.firstFatal);
  return { results };
}
