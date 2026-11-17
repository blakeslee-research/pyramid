// mail_search as a category operation (D4c-mail plan §2.1 rule 1, §2.3): the orchestration of the old mail service
// (src/mail/service.ts at commit 20dd784, `search`, inside its read session; that version is kept as the test oracle
// test/oracle/mail-service-head.ts) moved over the checked mail connector. CATEGORY code. The facade keeps requireFamily,
// every input check, the query hash and the cursor decode (all before the session, as in the old service) and passes
// their results as MailSearchArgs; this runs inside the call's session.
//
// Order, as in the old service: resolve the folder (the session's folder view, refreshed once on a miss), refuse a cursor
// read from another folder (compared by container local id, which is equal exactly when sameFolder holds), then EXAMINE,
// UID SEARCH and the listing FETCH (the connector's search), then the envelopes and the next cursor (the presenter).
import { BridgeError } from '../../../core/errors';
import type { Page } from '../../../core/services';
import type { CallContext, Checked, LocalId, MailCapability } from '../../../gateway/contract';
import { packMailboxLocal } from '../../../protocols/imap/local-id';
import type { MailConnector, MailPageRequest, MailQuery } from '../dto';
import { presentSearchPage, type MailEnvelopeOut } from '../present/icloud';
import { resolveMailFolderRef, type MailFolderRef } from './folders';

/**
 * What the old service's search validation produced (its `search` before withImapSession, src/mail/service.ts:770-794
 * at commit 20dd784; the facade's searchArg now), unchanged: `folder`
 * (lineArg, 1..200), `terms` (optLine each; a key may hold undefined), `since` and `before` (dateArg), `unreadOnly` and
 * `flaggedOnly` (false when absent), `limit` (1..LIMITS.mailSearchMax), `includeSnippets`, the query hash `qh` and the
 * decoded cursor `{ f: String(c.f), uv: Number(c.uv), u: Number(c.u) }` or null.
 */
export interface MailSearchArgs {
  readonly folder: string;
  /**
   * D6b stage 2: the folder as the tool layer classified it (a role, an exact mailbox name or a container local id), resolved
   * against the session's listing with no role interpretation of an exact name (resolveMailFolderRef). Absent (every call that
   * does not come through the tool layer): `folder` is resolved as it always was. `folder` stays the text the caller gave,
   * which is what the query hash and the cursor are bound to.
   */
  readonly folderRef?: MailFolderRef;
  readonly terms: { readonly from?: string; readonly to?: string; readonly subject?: string; readonly text?: string };
  readonly since?: string;
  readonly before?: string;
  readonly unreadOnly: boolean;
  readonly flaggedOnly: boolean;
  readonly limit: number;
  readonly includeSnippets: boolean;
  /** queryHash of the criteria (the old service's `qh`): the next cursor is bound to it. */
  readonly queryHash: string;
  readonly cursor: { readonly f: string; readonly uv: number; readonly u: number } | null;
}

/** The connector query: the old service's criteria (each term only when given, in its order; a blank term is passed on
 *  and the IMAP command builder omits it, as it did there), UNSEEN and FLAGGED only when asked for. */
function queryOf(container: LocalId, a: MailSearchArgs): MailQuery {
  const t = a.terms;
  return {
    container,
    ...(t.from !== undefined ? { from: t.from } : {}),
    ...(t.to !== undefined ? { to: t.to } : {}),
    ...(t.subject !== undefined ? { subject: t.subject } : {}),
    ...(t.text !== undefined ? { text: t.text } : {}),
    ...(a.since !== undefined ? { since: a.since } : {}),
    ...(a.before !== undefined ? { before: a.before } : {}),
    ...(a.unreadOnly ? { unreadOnly: true as const } : {}),
    ...(a.flaggedOnly ? { flaggedOnly: true as const } : {}),
    includeSnippets: a.includeSnippets,
  };
}

/** One page of envelopes, newest first (the old service's MailService.search, inside the session). */
export async function searchMail(_ctx: CallContext<MailCapability>, conn: Checked<MailConnector>, a: MailSearchArgs): Promise<Page<MailEnvelopeOut>> {
  const container = a.folderRef !== undefined
    ? await resolveMailFolderRef(conn, a.folderRef, 'folder', { fresh: false })
    : await conn.resolveContainer({ ref: a.folder, field: 'folder' });
  // The old service: `!sameFolder(cursor.f, mailbox)`. Container local ids are equal exactly when sameFolder holds; a cursor folder
  // that has no local id (a lone surrogate) names no listed folder, as sameFolder said.
  if (a.cursor !== null && packMailboxLocal(a.cursor.f) !== container.local) throw new BridgeError('invalid_input', { field: 'cursor' });
  const page: MailPageRequest = {
    limit: a.limit,
    position: a.cursor === null ? null : { f: a.cursor.f, uv: a.cursor.uv, u: a.cursor.u },
  };
  const found = await conn.search(queryOf(container.local, a), page);
  // The tool layer (the only caller that passes a folder reference) also gets the received time.
  return presentSearchPage(found, a.queryHash, a.includeSnippets, a.folderRef !== undefined);
}
