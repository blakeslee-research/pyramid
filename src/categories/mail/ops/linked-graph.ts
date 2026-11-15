// The Microsoft 365 (Graph) mail reads as category operations: the orchestration of today's Graph mail service
// (src/linked/graph.ts: listFolders, search, get, getAttachment, after their input checks) over the checked graph-mail
// connector, one function per tool, each followed by its presenter (present/graph.ts). CATEGORY code.
//
// The facade (src/linked/graph.ts once it delegates) keeps the family switch, openVault, every input check (searchArgs,
// the query hash, the id decode, the index, maxChars) and the cursor's decode and checks, all before any request as
// today, and passes their results here. No call context: linked reads charge no quota, compose nothing and write
// nothing (today's service has no quota, gate or audit step), so these take only the checked connector.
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

/** mail_list_folders (today's listFolders, after the family check and openVault). */
export async function listGraphFolders(conn: Checked<MailConnector>): Promise<MailFolder[]> {
  return presentGraphFolders(await conn.listContainers({ counts: true }));
}

/**
 * mail_search (today's search, after searchArgs, the query hash and the cursor checks). `cursor` is today's validated
 * cursor `{f, t}` (decodeCursor 'graph', FOLDER_REF_RE, SKIPTOKEN_RE or SKIP_RE), or null for the first page.
 */
export async function searchGraph(
  conn: Checked<MailConnector>, a: SearchArgs, qh: string, cursor: { readonly f: string; readonly t: string } | null,
): Promise<Page<MailEnvelope>> {
  const container = await conn.resolveContainer({ ref: a.folder, field: 'folder' });
  // Today: `cursor.f !== folder.ref`; the container's local is today's folder reference byte for byte.
  if (cursor !== null && cursor.f !== container.local) throw new BridgeError('invalid_input', { field: 'cursor' });
  const page: MailPageRequest = { limit: a.limit, position: cursor === null ? null : { f: cursor.f, t: cursor.t } };
  const found = await conn.search(linkedSearchQuery(container.local, a), page);
  return presentGraphPage(found, container, qh, a);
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
  return presentGraphAttachment(fetched, idx, maxChars);
}
