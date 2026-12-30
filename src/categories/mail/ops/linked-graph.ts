// The Microsoft 365 (Graph) mail reads as category operations: the orchestration of today's Graph mail service
// (src/linked/graph.ts: listFolders, search, get, getAttachment, after their input checks) over the checked graph-mail
// connector, one function per tool, each followed by its presenter (present/graph.ts). CATEGORY code.
//
// The entry (src/categories/mail/entry.ts createRestMailEntry, one per Microsoft account since Run 2 S2) keeps the family
// switch, the vault, every input check (searchArgs, the query hash, the id decode, the index, maxChars) and the cursor's
// decode and checks, all before any request as today, and passes their results here. These READS use no call context
// member (no quota, compose or write), so they take only the checked connector; the entry calls them from
// runRestMailCall's operation, which also receives the context. Writes go through the shared operations (ops/update.ts,
// ops/compose.ts, ops/remove.ts).
//
// Order, as today:
//  - mail_list_folders: the folder tree and the six well-known folders (the connector's listContainers, which also
//    applies the 1,000-folder and 60-request limits), then the output;
//  - mail_search: the folder (resolveContainer: a role keyword through its well-known folder, else the folder tree), the
//    cursor's folder against the resolved one (no request on a mismatch), the one listing request with the client
//    filter and the limit (the connector's search), then the envelopes and the next cursor;
//  - mail_get and mail_get_attachment: the connector's fetchMessage (the meta read, the parent folder read, the raw or
//    structured reads, the 4 MiB attachment refusal), then the parse or the extraction.
import { BridgeError } from '../../../core/errors';
import type { AttachmentContent, MailEnvelope, MailFolder, MailMessage, Page } from '../../../core/services';
import type { Checked, LocalId } from '../../../gateway/contract';
import type { SearchArgs } from '../../../protocols/mailrest/common';
import type { MailConnector, MailPageRequest, MailQuery } from '../dto';
import { presentGraphAttachment, presentGraphFolders, presentGraphMessage, presentGraphPage } from '../present/graph';
import { presentContainerList, withLinkedFacts, type MailFolderOut } from '../present/icloud';
import { resolveMailFolderRef, type MailFolderRef } from './folders';
import { withBinaryHint } from './read';

/** The connector query of a linked search: each criterion only when given, the two filters only when asked for. */
export function linkedSearchQuery(container: LocalId, a: SearchArgs): MailQuery {
  return {
    container,
    ...(a.from !== undefined ? { from: a.from } : {}),
    ...(a.to !== undefined ? { to: a.to } : {}),
    ...(a.subject !== undefined ? { subject: a.subject } : {}),
    ...(a.text !== undefined ? { text: a.text } : {}),
    ...(a.since !== undefined ? { since: a.since } : {}),
    ...(a.before !== undefined ? { before: a.before } : {}),
    ...(a.unreadOnly ? { unreadOnly: true as const } : {}),
    ...(a.flaggedOnly ? { flaggedOnly: true as const } : {}),
    includeSnippets: a.includeSnippets,
  };
}

/**
 * mail_list_folders (today's listFolders, after the family check and openVault). D6b stage 2: the container DTO's facts, with
 * the container's local id (today's folder reference, `wk:…` or `id:…`) as the legacy id of the folder, which the tool layer
 * encodes as `f2.m365.<b64url(local)>`.
 */
export async function listGraphFolders(conn: Checked<MailConnector>, containers = false): Promise<MailFolder[] | MailFolderOut[]> {
  const list = await conn.listContainers({ counts: true });
  return containers ? presentContainerList(list, (c) => c.local) : presentGraphFolders(list);
}

/**
 * mail_search (today's search, after searchArgs, the query hash and the cursor checks). `cursor` is today's validated
 * cursor `{f, t}` (decodeCursor 'graph', FOLDER_REF_RE, SKIPTOKEN_RE or SKIP_RE), or null for the first page.
 */
export async function searchGraph(
  conn: Checked<MailConnector>, a: SearchArgs, qh: string, cursor: { readonly f: string; readonly t: string } | null,
  /** D6b stage 2: the folder as the tool layer classified it (a role, an exact name or a container local id); absent: `a.folder` as today. */
  folderRef?: MailFolderRef,
): Promise<Page<MailEnvelope>> {
  const container = folderRef !== undefined
    ? await resolveMailFolderRef(conn, folderRef, 'folder', { fresh: false })
    : await conn.resolveContainer({ ref: a.folder, field: 'folder' });
  // Today: `cursor.f !== folder.ref`; the container's local is today's folder reference byte for byte.
  if (cursor !== null && cursor.f !== container.local) throw new BridgeError('invalid_input', { field: 'cursor' });
  const page: MailPageRequest = { limit: a.limit, position: cursor === null ? null : { f: cursor.f, t: cursor.t } };
  const found = await conn.search(linkedSearchQuery(container.local, a), page);
  const out = presentGraphPage(found, container, qh, a);
  // D6b stage 2, tool layer only: received time; answered and sizeBytes null where the provider cannot tell.
  return folderRef === undefined ? out : withLinkedFacts(out, found.items);
}

/** mail_get (today's get, after decodeM365MessageId and maxCharsArg). `gid` is the Graph message id. */
export async function getGraphMessage(conn: Checked<MailConnector>, gid: string, maxChars: number): Promise<MailMessage> {
  const fetched = await conn.fetchMessage(gid as LocalId, { mode: 'get' });
  if (fetched.mode !== 'linked') throw new BridgeError('internal');
  return presentGraphMessage(fetched, gid, maxChars);
}

/** mail_get_attachment (today's getAttachment, after decodeM365MessageId, the index and maxCharsArg). */
export async function getGraphAttachment(conn: Checked<MailConnector>, gid: string, idx: number, maxChars: number): Promise<AttachmentContent> {
  const fetched = await conn.fetchMessage(gid as LocalId, { mode: 'attachment' });
  if (fetched.mode !== 'attachment') throw new BridgeError('internal');
  return withBinaryHint(() => presentGraphAttachment(fetched, idx, maxChars));
}
