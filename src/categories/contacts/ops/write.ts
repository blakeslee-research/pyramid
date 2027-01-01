// contacts_upsert (create and update) and contacts_delete as category operations (GATEWAY-CONTRACTS C§24): the old service's
// upsert and delete, with the shared readForWrite, refuseDuplicateName and indexAfterWrite, from their first CardDAV or
// storage call on (src/contacts/service.ts at commit 60195b3, kept as test/oracle/contacts-service-head.ts), over the checked
// contacts connector. CATEGORY code. The old `consume` is ctx.quota (called with the cap the facade's write policy gives), the
// old `backup` is ctx.backup, and the body and tag a write starts from are this call's core-recorded snapshot
// (ctx.snapshotText(), ctx.snapshotOf().etag), never a connector's return value.
//
// The order of every write, as the old service ran it (a step that fails ends the call; nothing after it happens):
//   create:  quota(contact-writes) · refuseDuplicateName [listing, index, multiget, applies; only for a name with a key] ·
//            book (a second cache read, as the old cardDav.home()) · UID drawn · clock read · createCard · the address
//            check (the `local` the connector returned must be exactly book + UID + '.vcf', else the bare internal error;
//            it adds no request and no line) · indexAfterWrite
//   update:  book · readForWrite (snapshot · no tag → upstream_unavailable{etag_missing} · another
//            version → conflict · parse · groups refused) · quota(contact-writes) [D6b D-FIX-QUOTA: after the tag comparison] ·
//            applyFields (a gate refusal logged) · refuseDuplicateName on a rename · backup('update') · putCard with the
//            snapshot's tag · indexAfterWrite
//   delete:  book · readForWrite · quota(contact-writes) [D-FIX-QUOTA] · quota(deletes) · backup('delete') · deleteCard with the
//            snapshot's tag · indexAfterWrite
// D6b D-FIX-QUOTA: the update and delete quotas are charged AFTER the tag comparison, so a conflict, a missing tag or a card that
// is not there costs nothing (before D6b a conflict cost one contact write). A wildcard tag (`*`) never gets this far: the entry
// refuses it before any quota. A create has no tag; its quota stays first. A missing optional write
// method of the connector is unsupported{capability_missing}, before anything else (both CardDAV connectors have all three).
import { BridgeError } from '../../../core/errors';
import { sameEtagVersion } from '../../../core/etag';
import { encodePathId, type ContactId } from '../../../core/ids';
import { capFor, type EffectivePolicy } from '../../../core/policy';
import type { ContactsCallContext, ContactsOperation } from '../../../gateway/contacts-call';
import type { Checked, ToolLogReason } from '../../../gateway/contract';
import { VCardDoc } from '../../../protocols/vcard/vcard';
import { applyFields, isGroupCard, nameKey, newCardNameKeys, newCardText, readCard, shownNameKeys, type ValidFields } from '../../../protocols/vcard/vcard-map';
import type { ContactsConnector } from '../dto';
import { entryFor, isPerson, parseSummary, syncIndex } from '../index';
import type { ContactsOpsEnv } from './search';

/** Most existing contact ids named in a duplicate-name refusal. */
const DUPLICATE_IDS_MAX = 5;
export const DUPLICATE_NAME_HINT = 'A contact with this name already exists (its id is in ids). To add an email, phone, URL or '
  + 'address, update that contact instead (contacts_get for its etag, then contacts_upsert with its id): existing contacts '
  + 'can always be added to. Two contacts with the same name are refused so a look-alike cannot capture mail meant for the real one.';

/** contacts_upsert's create input as the facade checked it: validated fields with a name (the old upsert before the quota). */
export interface CheckedCreate {
  readonly fields: ValidFields;
}

/** contacts_upsert's update input as the facade checked it. */
export interface CheckedUpdate {
  /** The client's `c1.` id as given (and the call's backup target) and the path it decodes to. */
  readonly id: ContactId;
  readonly path: string;
  /** etagArg(i.etag): 1 to 512 characters, no control character, not `*`; compared with the snapshot's tag (sameEtagVersion). */
  readonly etag: string;
  /** validateFields(i.fields). */
  readonly fields: ValidFields;
}

/** contacts_delete's input as the facade checked it. */
export interface CheckedDelete {
  readonly id: ContactId;
  readonly path: string;
  readonly etag: string;
}

type CheckedContactsConnector = Checked<ContactsConnector>;
type With<M extends 'createCard' | 'putCard' | 'deleteCard'> = CheckedContactsConnector & { readonly [K in M]-?: NonNullable<ContactsConnector[K]> };

/** The connector with its optional write method `m`, or unsupported{capability_missing} before anything is sent. */
function requireMethod<M extends 'createCard' | 'putCard' | 'deleteCard'>(conn: CheckedContactsConnector, m: M): With<M> {
  if (typeof conn[m] !== 'function') throw new BridgeError('unsupported', { reason: 'capability_missing' });
  return conn as With<M>;
}

/** After a successful write the index update is best effort: the next sync repairs it. Never throws. */
async function indexAfterWrite(ctx: ContactsCallContext, book: string,
  upsert: { path: string; etag: string | null; text: string } | null, deletePath: string | null): Promise<void> {
  try {
    const entry = upsert === null ? null : entryFor(upsert.path, upsert.etag, upsert.text);
    const deletes = deletePath !== null ? [deletePath] : upsert !== null && entry === null ? [upsert.path] : [];
    if (entry === null && deletes.length === 0) return;
    await ctx.indexApply(book, entry === null ? [] : [entry], deletes);
  } catch {
    ctx.log.line({ level: 'warn', event: 'upstream', upstream: 'carddav', reason: 'index_update_failed' });
  }
}

/**
 * Refuses a name (nameKey) that another contact is already shown under, by its FN or by the name composed from its N parts,
 * after bringing the index up to date
 * (a failing sync fails closed). `selfPath` is the card being renamed (not a duplicate of itself).
 */
export async function refuseDuplicateName(env: ContactsOpsEnv, ctx: ContactsCallContext, conn: CheckedContactsConnector,
  names: readonly string[], selfPath: string | null): Promise<void> {
  if (names.length === 0) return;
  const synced = await syncIndex({ conn, ctx });
  let found = false;
  const ids: string[] = [];
  for (const e of synced.entries) {
    if (e.href === selfPath) continue;
    const s = parseSummary(e.summaryJson);
    if (!isPerson(s) || !(names.includes(nameKey(s.fn)) || (s.composed !== undefined && names.includes(nameKey(s.composed))))) continue;
    found = true;
    try {
      if (ids.length < DUPLICATE_IDS_MAX) ids.push(encodePathId('c1', e.href));
    } catch {
      // an unencodable href is still a duplicate; it just cannot be named
    }
  }
  if (!found) return;
  ctx.log.line({ level: 'warn', event: 'gate', decision: 'refused', reason: 'duplicate_contact_name' });
  throw new BridgeError('gate_refused', { reason: 'duplicate_contact_name', field: 'fullName', ids, hint: DUPLICATE_NAME_HINT });
}

/**
 * GET the card (conn.snapshot, after the home acquisition the caller made), comparing its ETag with the one the caller read
 * (another version → conflict; RFC 9110 weak comparison, D4c-0a). The body and tag are the call's recorded snapshot; the
 * returned `etag` is the snapshot's (strong form), which is what the write sends in If-Match. A read without a tag is refused
 * HERE, before the backup, as upstream_unavailable{etag_missing} (declared difference D-CON-NOETAG: the old code wrote with
 * the client's tag). No snapshot recorded after a successful GET (a core defect) is the bare internal error.
 */
async function readForWrite(ctx: ContactsCallContext, conn: CheckedContactsConnector, path: string, etag: string)
  : Promise<{ body: string; etag: string; doc: VCardDoc }> {
  await conn.snapshot(path);
  const snap = ctx.snapshotOf();
  const body = ctx.snapshotText();
  if (snap === null || body === null) throw new BridgeError('internal');
  if (snap.etag === null) throw new BridgeError('upstream_unavailable', { reason: 'etag_missing' });
  if (!sameEtagVersion(snap.etag, etag)) throw new BridgeError('conflict');
  const doc = VCardDoc.parse(body);
  // Groups are read-only (§1 non-goals).
  if (isGroupCard(doc)) throw new BridgeError('unsupported', { reason: 'contact_group' });
  return { body, etag: snap.etag, doc };
}

/** contacts_upsert without an id: the quota, the duplicate-name check, the address book, a new card (UID drawn, clock read),
 *  createCard, the address check, the index. */
export function createOp(env: ContactsOpsEnv, policy: EffectivePolicy, i: CheckedCreate): ContactsOperation<{ id: ContactId; etag: string | null; created: boolean; backupId: number | null }> {
  return async (ctx, checked) => {
    const conn = requireMethod(checked, 'createCard');
    const { fields } = i;
    await ctx.quota('contact-writes', capFor(policy, 'contact-writes'));
    // No second contact under an existing name (after the quota, which is charged before any request, SEC-22).
    await refuseDuplicateName(env, ctx, conn, newCardNameKeys(fields), null);
    const book = await conn.book();
    const uid = crypto.randomUUID().toUpperCase();
    const path = `${book}${uid}.vcf`;
    const text = newCardText(fields, uid, env.now());
    const created = await conn.createCard(book, uid, text);
    if (created.local !== path) throw new BridgeError('internal');
    const { etag } = created;
    await indexAfterWrite(ctx, book, { path, etag, text }, null);
    return { id: encodePathId('c1', path), etag, created: true, backupId: null };
  };
}

/** contacts_upsert with an id: the quota, the address book, readForWrite, the protection + edit, the backup, putCard with the
 *  snapshot's tag, the index. */
export function updateOp(env: ContactsOpsEnv, policy: EffectivePolicy, i: CheckedUpdate): ContactsOperation<{ id: ContactId; etag: string | null; created: boolean; backupId: number | null }> {
  return async (ctx, checked) => {
    const conn = requireMethod(checked, 'putCard');
    const { id, path, etag, fields } = i;
    const book = await conn.book();
    const cur = await readForWrite(ctx, conn, path, etag);
    // D-FIX-QUOTA: charged once the tag has matched (was: before the book and the snapshot).
    await ctx.quota('contact-writes', capFor(policy, 'contact-writes'));
    const before = readCard(cur.doc);
    const namesBefore = shownNameKeys(before.fn, before.n);
    try {
      applyFields(cur.doc, fields, env.now());
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'gate_refused') ctx.log.line({ level: 'warn', event: 'gate', decision: 'refused', reason: (e.detail.reason ?? 'gate') as ToolLogReason });
      throw e;
    }
    // A rename (bridge-created cards, or filling in an empty name) may not take another contact's name.
    const after = readCard(cur.doc);
    const newNames = shownNameKeys(after.fn, after.n).filter((k) => !namesBefore.includes(k));
    if (newNames.length > 0) await refuseDuplicateName(env, ctx, conn, newNames, path);
    const text = cur.doc.toString();
    const backupId = await ctx.backup('update');
    const put = await conn.putCard(path, text, cur.etag);
    await indexAfterWrite(ctx, book, { path, etag: put.etag, text }, null);
    return { id, etag: put.etag, created: false, backupId };
  };
}

/** contacts_delete: the quota, the address book, readForWrite, the deletes quota, the backup, deleteCard with the snapshot's
 *  tag, the index. */
export function deleteOp(env: ContactsOpsEnv, policy: EffectivePolicy, i: CheckedDelete): ContactsOperation<{ deleted: true; backupId: number }> {
  return async (ctx, checked) => {
    const conn = requireMethod(checked, 'deleteCard');
    const { path, etag } = i;
    const book = await conn.book();
    const cur = await readForWrite(ctx, conn, path, etag);
    // D-FIX-QUOTA: charged once the tag has matched (was: before the book and the snapshot).
    await ctx.quota('contact-writes', capFor(policy, 'contact-writes'));
    await ctx.quota('deletes', capFor(policy, 'deletes'));
    const backupId = await ctx.backup('delete');
    await conn.deleteCard(path, cur.etag);
    await indexAfterWrite(ctx, book, null, path);
    return { deleted: true as const, backupId };
  };
}
