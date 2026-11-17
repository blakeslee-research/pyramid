// mail_list_folders as a category operation (D4c-mail plan §2.1 rule 1, §2.3): the orchestration of the old mail
// service (src/mail/service.ts at commit 20dd784, `listFolders`, inside its read session; that version is kept as the
// test oracle test/oracle/mail-service-head.ts) moved over the checked mail connector. CATEGORY code. The facade
// (src/mail/service.ts) keeps requireFamily and opens the call's session; this runs inside it.
//
// Order, as in the old service: the folder view (the session's cache, or LIST and the cache write), the
// too-many-folders refusal before any count is asked for, then the STATUS counts over the same view (served from the
// session's folder memo: no second listing), then the output. The STATUS loop itself (at most 200 folders, the 5-second
// reserve before the deadline, a vanished folder dropping the folder cache) is the connector's.
import { BridgeError } from '../../../core/errors';
import type { CallContext, Checked, MailCapability } from '../../../gateway/contract';
import { resolveContainerRef } from '../../../gateway/resolve';
import { packMailboxLocal } from '../../../protocols/imap/local-id';
import { MAIL_FOLDER_ROLES, type MailConnector, type MailContainerDto, type MailFolderRole, type MailRefField } from '../dto';
import type { MailFolder } from '../../../core/services';
import { presentFolders, type MailFolderOut } from '../present/icloud';

/** mail_list_folders: more folders than this → too_large{too_many_folders} (the old service's FOLDERS_LISTED_MAX; a unit
 *  test ties the two places together through the test oracle). */
export const FOLDERS_LISTED_MAX = 1_000;

/** Every folder with its role and fresh counts (the old service's MailService.listFolders, after requireFamily, inside the
 *  session). */
export async function listMailFolders(_ctx: CallContext<MailCapability>, conn: Checked<MailConnector>, containers = false): Promise<MailFolder[] | MailFolderOut[]> {
  const view = await conn.listContainers({ counts: false });
  if (view.length > FOLDERS_LISTED_MAX) throw new BridgeError('too_large', { reason: 'too_many_folders', limit: FOLDERS_LISTED_MAX });
  const counted = await conn.listContainers({ counts: true });
  return presentFolders(counted, containers);
}

// =====================================================================================================================
// D6b stage 2: folder references (mail_search.folder, mail_update.moveTo)
//
// A folder reference reaches the operations already classified by the tool layer, as one of three forms, and is resolved HERE,
// inside the entry's own session, against a listing taken in this call (SEC-97):
//  - `{ role }`    a role keyword (inbox, sent, drafts, trash, junk, archive): the container holding that role, with the
//                  connector's own role resolution (overrides, SPECIAL-USE, names);
//  - `{ local }`   a container local id (a linked account's `f2.<account>.…` folder id decodes to one);
//  - `{ mailbox }` an EXACT mailbox name, with NO role interpretation: a mailbox literally named "Drafts" is that mailbox, not the
//                  Drafts role (the gap of an `f2` id whose name is a role word). An iCloud folder id decodes to its mailbox name.
// A reference missing from the listing is not_found{field}; the protection of Drafts and Sent (SEC-60, SEC-97) is applied by the
// operation to the RESOLVED container's role and role hints, never to the text the caller used.

/** A folder reference after classification (see above). */
export type MailFolderRef =
  | { readonly role: MailFolderRole }
  | { readonly local: string }
  | { readonly mailbox: string };

/** True for a well-formed reference of one of the three forms (the entries re-validate every input). */
export function isMailFolderRef(v: unknown): v is MailFolderRef {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const keys = Object.keys(v);
  if (keys.length !== 1) return false;
  const o = v as Record<string, unknown>;
  if (keys[0] === 'role') return typeof o.role === 'string' && (MAIL_FOLDER_ROLES as readonly string[]).includes(o.role);
  if (keys[0] === 'local') return typeof o.local === 'string' && o.local.length > 0 && o.local.length <= 1_500;
  if (keys[0] === 'mailbox') return typeof o.mailbox === 'string' && o.mailbox.length > 0 && o.mailbox.length <= 1_500;
  return false;
}

/**
 * The container a reference names, resolved inside the session. `fresh` (every write: SEC-97, D-FRESH) first takes a fresh
 * listing (IMAP: a LIST that rewrites the folder cache), so a move never lands in a folder the cache still believes in; the
 * session's memo then serves the role resolution from that same fresh view. A read takes the session's folder view as it is.
 * `field` is the input field a refusal names ('folder', 'moveTo').
 */
export async function resolveMailFolderRef(
  conn: Checked<MailConnector>, ref: MailFolderRef, field: MailRefField, o: { readonly fresh: boolean },
): Promise<MailContainerDto> {
  if ('role' in ref) {
    if (o.fresh) await conn.listContainers({ counts: false, fresh: true });
    return conn.resolveContainer({ role: ref.role });
  }
  // A read's exact name resolves exactly as today's folder string did (the connector's own name rule and requests: IMAP its
  // cached view with today's one refresh LIST on a miss, Graph its folder walk only, no well-known reads).
  if ('mailbox' in ref && !o.fresh) return conn.resolveContainer({ ref: ref.mailbox, field });
  const listing = await conn.listContainers({ counts: false, ...(o.fresh ? { fresh: true } : {}) });
  let local: string;
  if ('local' in ref) {
    local = ref.local;
  } else {
    // An exact name: the listing's own full name, or the local id the name packs to (IMAP spellings of INBOX share one), or (a
    // linked folder id decoded to its local id) the local id itself. Selectable containers only, as the old exact-name rule.
    const packed = packMailboxLocal(ref.mailbox);
    const hit = listing.find((c) => c.selectable && (c.fullName === ref.mailbox || (packed !== null && c.local === packed) || c.local === ref.mailbox));
    if (hit === undefined) throw new BridgeError('not_found', { field });
    local = hit.local;
  }
  return resolveContainerRef(listing, { local }, field);
}
