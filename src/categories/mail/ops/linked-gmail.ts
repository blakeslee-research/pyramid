// The Gmail mail reads as category operations: the orchestration of today's Gmail mail service (src/linked/gmail.ts:
// listFolders, search, get, getAttachment, after their input checks) over the checked gmail-mail connector, one function
// per tool, each followed by its presenter (present/gmail.ts). CATEGORY code.
//
// The facade (src/linked/gmail.ts once it delegates) keeps the family switch, openVault and every input check
// (searchArgs, the query hash, the id decode, the index, maxChars), all before any request as today, and passes their
// results here. Unlike Graph, today's Gmail search checks its cursor only AFTER resolving the folder, so the cursor's
// decode and checks are here, in that order. No call context: linked reads charge no quota, compose nothing and write
// nothing (today's service has no quota, gate or audit step), so these take only the checked connector.
//
// Order, as today:
//  - mail_list_folders: the labels, the 1,000-label refusal and the counts of the first 50 (the connector's
//    listContainers), then the output with All Mail last;
//  - mail_search: the `archive` refusal with today's hint (category text: no request), the folder (resolveContainer: All
//    Mail and the role labels with no request, else the labels), the cursor (pattern, decode, folder, page token), the
//    listing and the metadata reads (the connector's search), then the envelopes and the next cursor;
//  - mail_get and mail_get_attachment: the connector's fetchMessage (the minimal read, the raw or full read, the 4 MiB
//    attachment refusal), then the parse or the extraction.
import { BridgeError } from '../../../core/errors';
import { decodeCursor, ID_PATTERNS } from '../../../core/ids';
import type { AttachmentContent, MailEnvelope, MailFolder, MailMessage, Page } from '../../../core/services';
import type { Checked, LocalId } from '../../../gateway/contract';
import type { SearchArgs } from '../../../protocols/mailrest/common';
import type { MailConnector, MailPageRequest } from '../dto';
import { presentGmailAttachment, presentGmailFolders, presentGmailMessage, presentGmailPage } from '../present/gmail';
import { linkedSearchQuery } from './linked-graph';

/** Today's refusal of the `archive` role keyword (src/linked/gmail.ts resolveFolder), byte for byte: Gmail has no
 *  archive label. Category text: the connector error vocabulary admits no such hint. */
export const GMAIL_ARCHIVE_HINT = 'Gmail has no archive folder: archived mail is in "All Mail" (without the INBOX label).';
/** Today's page token (src/linked/gmail.ts PAGE_TOKEN_RE). */
const PAGE_TOKEN_RE = /^[A-Za-z0-9_-]{1,512}$/;

const badCursor = (): never => { throw new BridgeError('invalid_input', { field: 'cursor' }); };

/** mail_list_folders (today's listFolders, after the family check and openVault). */
export async function listGmailFolders(conn: Checked<MailConnector>): Promise<MailFolder[]> {
  return presentGmailFolders(await conn.listContainers({ counts: true }));
}

/**
 * mail_search (today's search, after searchArgs and the query hash). `rawCursor` is `a.cursor` as searchArgs returned
 * it, not yet decoded: today decodes and checks it after resolving the folder.
 */
export async function searchGmail(conn: Checked<MailConnector>, a: SearchArgs, qh: string, rawCursor: string | undefined): Promise<Page<MailEnvelope>> {
  // Today's resolveFolder: `folder.trim().toLowerCase() === 'archive'` → not_found{field, hint}, before any request.
  if (a.folder.trim().toLowerCase() === 'archive') throw new BridgeError('not_found', { field: 'folder', hint: GMAIL_ARCHIVE_HINT });
  const container = await conn.resolveContainer({ ref: a.folder, field: 'folder' });
  let position: { f: string; t: string } | null = null;
  if (rawCursor !== undefined) {
    if (!ID_PATTERNS.cursor.test(rawCursor)) return badCursor();
    const c = decodeCursor(rawCursor, 'gmail', qh);
    // Today: `String(c.f) !== ref`, with ref = `labelId ?? '*'`: the container's local byte for byte.
    if (String(c.f) !== container.local || !PAGE_TOKEN_RE.test(String(c.t))) return badCursor();
    position = { f: String(c.f), t: String(c.t) };
  }
  const page: MailPageRequest = { limit: a.limit, position };
  const found = await conn.search(linkedSearchQuery(container.local, a), page);
  return presentGmailPage(found, container, qh, a);
}

/** mail_get (today's get, after decodeGmailMessageId and maxCharsArg). `gid` is the Gmail message id. */
export async function getGmailMessage(conn: Checked<MailConnector>, gid: string, maxChars: number): Promise<MailMessage> {
  const fetched = await conn.fetchMessage(gid as LocalId, { mode: 'get' });
  if (fetched.mode !== 'linked') throw new BridgeError('internal');
  return presentGmailMessage(fetched, gid, maxChars);
}

/** mail_get_attachment (today's getAttachment, after decodeGmailMessageId, the index and maxCharsArg). */
export async function getGmailAttachment(conn: Checked<MailConnector>, gid: string, idx: number, maxChars: number): Promise<AttachmentContent> {
  const fetched = await conn.fetchMessage(gid as LocalId, { mode: 'attachment' });
  if (fetched.mode !== 'attachment') throw new BridgeError('internal');
  return presentGmailAttachment(fetched, idx, maxChars);
}
