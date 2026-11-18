// The mail_update `remove` operation (owner decisions 43-46; D4c-mail plan §2.7 and amendment A-M6): the old mail service's
// runRemove (src/mail/service.ts at commit 20dd784, :657-736) moved over the checked mail connector and the call context. CATEGORY
// code: routing, protection, capability, quotas, labels and aggregation live here; every provider command lives in the
// connector (`listContainers`, `resolveContainer`, and ONE `update` with per-source destinations). The owner's stored
// choice (Archive or Trash) is read by the facade, after the write-policy check and before the session, and passed in;
// this operation never reads it.
//
// That version of the service is kept as the test oracle test/oracle/mail-service-head.ts.
//
// In order, every refusal before any quota or write (the old service's order, line numbers of src/mail/service.ts at
// 20dd784):
//  1. the container listing without counts, which loads the session's folder view (:660);
//  2. Archive chosen: the Archive role container, ALWAYS (even for a batch of drafts only); a missing role is the
//     missing-Archive refusal, unsupported{folder_role_missing, field 'remove', hint}; a resolved Archive that is a Trash
//     folder is refused the same way, so "Archive" never quietly means Trash (:661-667);
//  3. the route of each distinct SOURCE container (the container of the mailbox an id names, resolved by its local id from
//     the session's current view, so the routing sees the roles and hints the connector computed) (:668-677):
//       a Trash folder stays (already_in_trash), whatever was chosen;
//       a Drafts folder goes to Trash (draft_trashed with Archive chosen, trashed with Trash chosen);
//       the Archive container stays with Archive chosen (already_archived) and goes to Trash with Trash chosen (trashed);
//       anything else goes to Archive (archived) or Trash (trashed), as chosen;
//  4. when Trash is chosen or some route needs it: the Trash role container (its own refusal and hint when missing); that
//     resolution may have re-listed the folders, so with Archive chosen the Archive role is resolved AGAIN (refused when
//     now missing) and its guard re-run, and every route is recomputed against the refreshed view (:678-689);
//  5. protection (no move into Drafts or Sent) of the resolved Archive, then Trash, with field 'remove' (:690);
//  6. when some group really moves, the call's live capabilities must hold mail.update.move (:691-698);
//  7. the messages that will land in Trash, never one already there (:699-700);
//  8. the mail-updates quota for EVERY id (those that stay included), then the mail-trash quota for those (:701-705);
//  9. ONE connector update of every id in input order, with the flag change and the destination of every source container
//     (null: the group stays; it is still selected, checked and flag-updated, never moved) (:707-724);
// 10. the old service's items in input order, each with its `removal` label (null for a failed item), `removeTo` = the
//     choice, and its handling when nothing succeeded (:725-735).
//
// S2, REST bindings (a trailing `rest`, MailRestBinding, from the core; absent = iCloud, all of the above unchanged). A
// REST id names no source container and there is no session folder view, so the routing above cannot be computed: every
// id goes to the chosen container, resolved by its role (Archive: Graph's `archive` well-known folder, Gmail's archive,
// which removes INBOX; Trash: Deleted Items / TRASH), passed to ONE update as `moveTo`, and each item's label is
// `archived` or `trashed`. Then, as above: Archive never quietly means Trash; protection; the move capability; the
// mail-updates quota for every id and, with Trash chosen, the mail-trash quota for every id (a REST id cannot tell that a
// message is already in Trash). A missing Archive, at resolution or answered by the move itself (Graph: the vault's
// not_found or unsupported{m365_rejected} for the first move to `archive`, which the connector maps to
// unsupported{folder_role_missing}), is unsupported{folder_role_missing, field 'remove'} with the REST hint, which tells the owner to set the
// removal default to Trash (dto.ts MAIL_ARCHIVE_MISSING_HINT). Nothing is ever deleted permanently.
import { BridgeError } from '../../../core/errors';
import { freeze, nullObject } from '../../../core/intrinsics';
import type { MailRemoval, MailUpdateResult } from '../../../core/services';
import type { LocalId } from '../../../gateway/contract';
import { MAIL_ARCHIVE_MISSING_HINT, type MailContainerDto, type MailContainerTarget } from '../dto';
import { isDraftsFolder, isTrashFolder } from '../hooks';
import {
  chargeUpdateQuotas, countTrashLandings, flagChangeOf, localsOf, mapUpdateResults, plannedMoves, recordRestTargets, refuseProtectedDestination,
  requireMoveCapability, requireUpdatable, throwIfNothingSucceeded, updateTargets,
  type CheckedMailConnector, type MailCallContext, type MailDestination, type MailRestBinding, type MailUpdateArgs, type MailUpdateItem,
  type UpdateTarget,
} from './update';

// =====================================================================================================================
// The old service's texts (the same strings src/mail/service.ts exported at 20dd784; the facade now re-exports these;
// test/unit/categories/mail/ops-remove.test.ts pins them against the test oracle)

/** The missing-Archive refusal's hint (the old service's REMOVE_ARCHIVE_MISSING_HINT; owner decision 45). */
export const REMOVE_ARCHIVE_MISSING_HINT = 'The owner has chosen Archive for removed mail, but this iCloud account has no usable Archive '
  + 'folder, so nothing was moved or changed. Do not use trash instead unless the owner explicitly asks for Trash. Tell the owner: '
  + 'they can create a folder named Archive in iCloud Mail, or choose Trash for removed mail on the bridge\'s owner page.';
/** The missing-Trash refusal's hint (the old service's REMOVE_TRASH_MISSING_HINT). */
export const REMOVE_TRASH_MISSING_HINT = 'This iCloud account has no Trash folder, so nothing was moved or changed. Tell the owner.';
/** S2: the missing-Trash refusal's hint for a REST account (the missing-Archive one is dto.ts MAIL_ARCHIVE_MISSING_HINT). */
export const REMOVE_TRASH_MISSING_REST_HINT = 'This account has no Trash folder that can be used, so nothing was moved or changed. Tell the owner.';

// =====================================================================================================================
// Types

/** Where the owner chose removed mail to go (the facade reads it from the Durable Object; src/core/state.ts MailRemoveTarget). */
export type MailRemovePreference = NonNullable<MailUpdateResult['removeTo']>;

/** One source container's route: where its messages go (null: they stay) and what each item's `removal` says. */
interface RemoveRoute {
  readonly to: 'archive' | 'trash' | null;
  readonly removal: MailRemoval;
}

/** What the routing reads of a source container. */
type SourceFacts = Pick<MailContainerDto, 'local' | 'role' | 'roleHints'>;

// =====================================================================================================================
// Steps

/** unsupported{folder_role_missing, field 'remove'} with the role's hint (the old service's missingRemoveFolder). */
function missingRemoveFolder(role: 'archive' | 'trash', rest?: MailRestBinding): BridgeError {
  const hint = rest === undefined
    ? (role === 'archive' ? REMOVE_ARCHIVE_MISSING_HINT : REMOVE_TRASH_MISSING_HINT)
    : (role === 'archive' ? MAIL_ARCHIVE_MISSING_HINT : REMOVE_TRASH_MISSING_REST_HINT);
  return new BridgeError('unsupported', { reason: 'folder_role_missing', field: 'remove', hint });
}

/** True for the missing-role refusal (unsupported{folder_role_missing}), whoever raised it. */
function isRoleMissing(e: unknown): boolean {
  return e instanceof BridgeError && e.code === 'unsupported' && e.detail.reason === 'folder_role_missing';
}

/** The Archive or Trash role container; an unresolved role (after the connector's one refresh) → the remove refusal with
 *  its hint; any other error unchanged (the old service's removeRole). */
async function removeRole(conn: CheckedMailConnector, role: 'archive' | 'trash', rest?: MailRestBinding): Promise<MailContainerDto> {
  try {
    return await conn.resolveContainer({ role });
  } catch (e) {
    if (isRoleMissing(e)) throw missingRemoveFolder(role, rest);
    throw e;
  }
}

/** Archive chosen: the Archive role container, refused as missing when it is a Trash folder ("Archive" never quietly
 *  means Trash). Decided on the container as the connector describes it after the resolution (the old service: the view
 *  re-read after roleFolder). */
async function resolveArchive(conn: CheckedMailConnector, rest?: MailRestBinding): Promise<MailContainerDto> {
  const archive = await removeRole(conn, 'archive', rest);
  if (isTrashFolder(archive)) throw missingRemoveFolder('archive', rest);
  return archive;
}

/** S2: `remove` for a REST binding (see the header): every id to the chosen container, by role, as one `moveTo` update. */
async function runRestRemove(ctx: MailCallContext, conn: CheckedMailConnector, req: MailUpdateArgs, removeTo: MailRemovePreference,
  rest: MailRestBinding): Promise<MailUpdateResult> {
  const updatable = requireUpdatable(conn);
  const targets = updateTargets(req.refs, rest);
  // 1. The chosen container, by role (Archive never quietly means Trash).
  const dest = removeTo === 'archive' ? await resolveArchive(conn, rest) : await removeRole(conn, 'trash', rest);
  // 2. Nothing moves into Drafts or Sent.
  refuseProtectedDestination(ctx, dest, 'remove');
  const moves = plannedMoves(targets, () => dest);
  // 3. The move capability.
  await requireMoveCapability(ctx, moves);
  // 4. All or nothing, before the first write: every id, then (Trash chosen) every id against the trash cap.
  await chargeUpdateQuotas(ctx, targets.length, removeTo === 'trash' ? countTrashLandings(moves, () => true) : 0);
  // 5. One update, the destination as `moveTo` (a REST id names no source container); the write targets recorded first
  // for the inspectors (review finding C-4).
  recordRestTargets(ctx, targets, dest);
  let outcome: Awaited<ReturnType<typeof updatable.update>>;
  try {
    outcome = await updatable.update(localsOf(targets), { ...flagChangeOf(req), moveTo: freeze({ local: dest.local }) });
  } catch (e) {
    // The provider answered that the Archive folder does not exist: the Graph connector maps the vault's not_found and
    // unsupported{m365_rejected} for a move to `archive` (nothing moved yet) to unsupported{folder_role_missing}, for the
    // whole call (review finding C-5); the REST hint is attached here.
    if (removeTo === 'archive' && isRoleMissing(e)) throw missingRemoveFolder('archive', rest);
    throw e;
  }
  // 6. The items with their labels, in input order; then the handling when nothing succeeded.
  const removal: MailRemoval = removeTo === 'archive' ? 'archived' : 'trashed';
  const results = mapUpdateResults(targets, outcome, rest).map((item): MailUpdateItem => ({ ...item, removal: item.ok ? removal : null }));
  throwIfNothingSucceeded(results, outcome.firstFatal);
  return { results, removeTo };
}

/** The old service's `route`, over the source container's role and hints. */
function routeOf(src: SourceFacts, removeTo: MailRemovePreference, archive: MailDestination | null): RemoveRoute {
  if (isTrashFolder(src)) return { to: null, removal: 'already_in_trash' };
  if (isDraftsFolder(src)) return { to: 'trash', removal: removeTo === 'archive' ? 'draft_trashed' : 'trashed' };
  if (removeTo === 'archive') {
    return archive !== null && src.local === archive.local ? { to: null, removal: 'already_archived' } : { to: 'archive', removal: 'archived' };
  }
  return { to: 'trash', removal: 'trashed' };
}

/** The distinct source containers of the call, in order of first appearance. */
function distinctSources(targets: readonly UpdateTarget[]): string[] {
  const out: string[] = [];
  for (const t of targets) if (!out.includes(t.source)) out.push(t.source);
  return out;
}

/** Every source container's route, from the session's CURRENT view: each one resolved by its local id (no refresh; an
 *  unlisted container is described from its name), in order of first appearance (the old service's routeAll). */
async function routeAll(conn: CheckedMailConnector, sources: readonly string[], removeTo: MailRemovePreference,
  archive: MailDestination | null): Promise<Map<string, RemoveRoute>> {
  const routes = new Map<string, RemoveRoute>();
  for (const source of sources) {
    const src = await conn.resolveContainer({ local: source as LocalId });
    // The connector describes the container it was asked about; anything else is a broken connector (fail closed).
    if (src.local !== source) throw new BridgeError('internal');
    routes.set(source, routeOf(src, removeTo, archive));
  }
  return routes;
}

function routeFor(routes: ReadonlyMap<string, RemoveRoute>, source: string): RemoveRoute {
  const r = routes.get(source);
  if (r === undefined) throw new BridgeError('internal');
  return r;
}

// =====================================================================================================================
// The operation

/**
 * mail_update with `remove`. `req` is the facade's validated request (src/mail/service.ts updateArg) with `remove` true (so
 * neither `trash` nor `moveTo`); `removeTo` is the owner's choice as the facade read it; the session is open. Returns
 * the old service's result: `{ results (each with `removal`), removeTo }`.
 */
export async function runMailRemove(ctx: MailCallContext, conn: CheckedMailConnector, req: MailUpdateArgs,
  removeTo: MailRemovePreference, rest?: MailRestBinding): Promise<MailUpdateResult> {
  // What the facade guarantees (its validator and setting read); fail closed if it did not hold.
  if (!req.remove || req.trash || req.moveTo !== undefined || (removeTo !== 'archive' && removeTo !== 'trash')) throw new BridgeError('internal');
  if (rest !== undefined) return runRestRemove(ctx, conn, req, removeTo, rest);
  const updatable = requireUpdatable(conn);
  const targets = updateTargets(req.refs);
  const sources = distinctSources(targets);

  // 1. The folder view.
  await conn.listContainers({ counts: false });
  // 2. Owner decision 45: with Archive chosen, a usable Archive folder is required, whatever the batch holds.
  let archive: MailContainerDto | null = removeTo === 'archive' ? await resolveArchive(conn) : null;
  // 3. The routes from the view as it is now.
  let routes = await routeAll(conn, sources, removeTo, archive);
  // 4. Trash, when needed; finding it may have re-listed the folders: Archive and its guard again, then every route.
  let trash: MailContainerDto | null = null;
  if (removeTo === 'trash' || [...routes.values()].some((r) => r.to === 'trash')) {
    trash = await removeRole(conn, 'trash');
    if (removeTo === 'archive') archive = await resolveArchive(conn);
    routes = await routeAll(conn, sources, removeTo, archive);
  }
  // 5. Nothing moves into Drafts or Sent: Archive, then Trash.
  for (const dest of [archive, trash]) if (dest !== null) refuseProtectedDestination(ctx, dest, 'remove');
  const destOf = (source: string): MailDestination | null => {
    const to = routeFor(routes, source).to;
    if (to === null) return null;
    const d = to === 'archive' ? archive : trash;
    if (d === null) throw new BridgeError('internal');
    return d;
  };
  const moves = plannedMoves(targets, destOf);
  // 6. The move capability, when anything really moves.
  await requireMoveCapability(ctx, moves);
  // 7. Only messages that will land in Trash count against the trash cap (one already there never does).
  const trashLocal = trash === null ? null : trash.local;
  const toTrash = countTrashLandings(moves, (d) => trashLocal !== null && d.local === trashLocal);
  // 8. All or nothing, before the first write: the general cap (every id), then the trash cap.
  await chargeUpdateQuotas(ctx, targets.length, toTrash);

  // 9. One update: every source container's destination (null: the group stays, still checked and flag-updated).
  const destinations = nullObject<Record<string, MailContainerTarget | null>>();
  for (const source of sources) {
    const d = destOf(source);
    destinations[source] = d === null ? null : freeze({ local: d.local });
  }
  const outcome = await updatable.update(localsOf(targets), flagChangeOf(req), { destinations: freeze(destinations) });

  // 10. The old service's items with their labels, in input order; then its handling when nothing succeeded.
  const items = mapUpdateResults(targets, outcome);
  const results = targets.map((t, i): MailUpdateItem => {
    const item = items[i];
    if (item === undefined) throw new BridgeError('internal');
    return { ...item, removal: item.ok ? routeFor(routes, t.source).removal : null };
  });
  throwIfNothingSucceeded(results, outcome.firstFatal);
  return { results, removeTo };
}
