// Microsoft 365 mail through Microsoft Graph v1.0, read-only (DESIGN §14.5): the FACADE of the linked work-mail account
// `m365` over the mail category. `createGraphMailService(deps, sctx)` keeps its export, its signature and its results, so
// the MCP tools and createServices see the same service. Each method does HERE, in today's order and with today's errors,
// everything that comes before the call's first Graph request: the family switch (m365.mail.read), then openVault (the
// account's link, read from storage: a missing, mismatched or unreadable link answers here, before any token is touched),
// then the re-validation of every input. It then runs ONE linked call (src/gateway/call-context.ts runLinkedMailCall: the
// graph-mail connector, src/connectors/graph-mail/index.ts, behind the checked connector, every request leaving through
// handles that ENFORCE its declaration over the vault opened here) with ONE category operation
// (src/categories/mail/ops/linked-graph.ts), which does the rest in today's order and presents the result
// (src/categories/mail/present/graph.ts):
//
//   method         tool                 here, before the first request                          operation
//   listFolders    mail_list_folders    family; openVault                                       listGraphFolders
//   search         mail_search          family; openVault; the query; its hash; the cursor      searchGraph
//   get            mail_get             family; openVault; the id; maxChars                     getGraphMessage
//   getAttachment  mail_get_attachment  family; openVault; the id; the index; maxChars          getGraphAttachment
//
// The cursor stays checked here, as today, before any request: its pattern, its decode (kind 'graph', this query's
// hash), its folder reference and its page token (the predicates of src/protocols/mailrest/graph.ts, today's patterns);
// the operation only compares its folder with the resolved one. `guarded` is today's: the family switch first, then
// openVault and everything after it inside one try, so anything that is not a BridgeError (thrown by the operation or
// the presenter) is the line internal_error {cid, reason: <tool>, errName} and a bare internal, as today; what connector
// code throws reaches it already sanitized by the checked connector.
//
// This file builds no request and reads no token: the vault it opens is handed, as it is, to runLinkedMailCall, whose
// bearer transport is that vault's raw request. The provider helpers live in src/protocols/mailrest/graph.ts, the
// requests in the connector, the orchestration in the operations and the results in the presenter.
import type { AppDeps, ServiceContext } from '../core/context';
import { BridgeError } from '../core/errors';
import { decodeCursor, decodeM365MessageId, ID_PATTERNS, queryHash } from '../core/ids';
import type { AttachmentContent, MailEnvelope, MailFolder, MailMessage, MailSearchQuery, Page, ReadMailService } from '../core/services';
import { getGraphAttachment, getGraphMessage, listGraphFolders, searchGraph } from '../categories/mail/ops/linked-graph';
import { runLinkedMailCall } from '../gateway/call-context';
import { linkedAccountFor, openVault, type LinkedApi } from '../gateway/oauth/access';
import { errName, intArg, maxCharsArg, searchArgs, searchHashInput } from '../protocols/mailrest/common';
import { isFolderRef, isSkip, isSkipToken } from '../protocols/mailrest/graph';

// The names this module has always exported, each re-exported from the module that now holds it.
/** Graph's well-known folder names for the bridge's roles; the most folders listed. */
export { GRAPH_FOLDERS_MAX, GRAPH_ROLE_FOLDERS } from '../protocols/mailrest/graph';

export function createGraphMailService(deps: AppDeps, sctx: ServiceContext): ReadMailService {
  const { cfg, log } = deps;
  const cid = sctx.correlationId;

  async function guarded<T>(op: string, fn: (api: LinkedApi) => Promise<T>): Promise<T> {
    if (cfg.effective['m365.mail.read'] !== true) throw new BridgeError('disabled');
    try {
      return await fn(await openVault(deps, sctx, linkedAccountFor(cfg, 'm365')));
    } catch (e) {
      if (e instanceof BridgeError) throw e;
      log.error('internal_error', { cid, reason: op, errName: errName(e) });
      throw new BridgeError('internal');
    }
  }

  return {
    listFolders: () => guarded('mail_list_folders', async (api): Promise<MailFolder[]> => {
      return runLinkedMailCall(deps, sctx, { tool: 'mail_list_folders', account: 'm365', api }, (conn) => listGraphFolders(conn));
    }),

    search: (q: MailSearchQuery) => guarded('mail_search', async (api): Promise<Page<MailEnvelope>> => {
      const a = searchArgs(q);
      const qh = await queryHash(searchHashInput(a));
      let cursor: { f: string; t: string } | null = null;
      if (a.cursor !== undefined) {
        if (!ID_PATTERNS.cursor.test(a.cursor)) throw new BridgeError('invalid_input', { field: 'cursor' });
        const c = decodeCursor(a.cursor, 'graph', qh);
        const t = String(c.t);
        if (!isFolderRef(String(c.f)) || !(isSkipToken(t) || isSkip(t))) throw new BridgeError('invalid_input', { field: 'cursor' });
        cursor = { f: String(c.f), t };
      }
      const position = cursor;
      return runLinkedMailCall(deps, sctx, { tool: 'mail_search', account: 'm365', api }, (conn) => searchGraph(conn, a, qh, position));
    }),

    get: (id: string, o: { maxChars: number }) => guarded('mail_get', async (api): Promise<MailMessage> => {
      const gid = decodeM365MessageId(id);
      const maxChars = maxCharsArg(o);
      return runLinkedMailCall(deps, sctx, { tool: 'mail_get', account: 'm365', api }, (conn) => getGraphMessage(conn, gid, maxChars));
    }),

    getAttachment: (id: string, index: number, o: { maxChars: number }) => guarded('mail_get_attachment', async (api): Promise<AttachmentContent> => {
      const gid = decodeM365MessageId(id);
      const idx = intArg(index, 'index', 0, 99);
      const maxChars = maxCharsArg(o);
      return runLinkedMailCall(deps, sctx, { tool: 'mail_get_attachment', account: 'm365', api }, (conn) => getGraphAttachment(conn, gid, idx, maxChars));
    }),
  };
}
