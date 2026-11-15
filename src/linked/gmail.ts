// Gmail (Google Workspace) mail through the Gmail API v1, read-only (DESIGN §14.5): the FACADE of the linked work-mail
// account `gmail` over the mail category. `createGmailMailService(deps, sctx)` keeps its export, its signature and its
// results, so the MCP tools and createServices see the same service. Each method does HERE, in today's order and with
// today's errors, everything that comes before the call's first Gmail request: the family switch (gmail.mail.read), then
// openVault (the account's link, read from storage: a missing, mismatched or unreadable link answers here, before any
// token is touched), then the re-validation of every input. It then runs ONE linked call (src/gateway/call-context.ts
// runLinkedMailCall: the gmail-mail connector, src/connectors/gmail-mail/index.ts, behind the checked connector, every
// request leaving through handles that ENFORCE its declaration over the vault opened here) with ONE category operation
// (src/categories/mail/ops/linked-gmail.ts), which does the rest in today's order and presents the result
// (src/categories/mail/present/gmail.ts):
//
//   method         tool                 here, before the first request                          operation
//   listFolders    mail_list_folders    family; openVault                                       listGmailFolders
//   search         mail_search          family; openVault; the query; its hash                  searchGmail
//   get            mail_get             family; openVault; the id; maxChars                     getGmailMessage
//   getAttachment  mail_get_attachment  family; openVault; the id; the index; maxChars          getGmailAttachment
//
// The search cursor is NOT checked here: today's Gmail search resolves the folder first (the `archive` refusal with its
// hint, the role labels and All Mail with no request, else the label list) and only then checks the cursor against it,
// so the operation receives the cursor exactly as searchArgs returned it and keeps that order. `guarded` is today's: the
// family switch first, then openVault and everything after it inside one try, so anything that is not a BridgeError
// (thrown by the operation or the presenter) is the line internal_error {cid, reason: <tool>, errName} and a bare
// internal, as today; what connector code throws reaches it already sanitized by the checked connector.
//
// This file builds no request and reads no token: the vault it opens is handed, as it is, to runLinkedMailCall, whose
// bearer transport is that vault's raw request. The provider helpers live in src/protocols/mailrest/gmail.ts, the
// requests in the connector, the orchestration in the operations and the results in the presenter.
import type { AppDeps, ServiceContext } from '../core/context';
import { BridgeError } from '../core/errors';
import { decodeGmailMessageId, queryHash } from '../core/ids';
import type { AttachmentContent, MailEnvelope, MailFolder, MailMessage, MailSearchQuery, Page, ReadMailService } from '../core/services';
import { getGmailAttachment, getGmailMessage, listGmailFolders, searchGmail } from '../categories/mail/ops/linked-gmail';
import { runLinkedMailCall } from '../gateway/call-context';
import { linkedAccountFor, openVault, type LinkedApi } from '../gateway/oauth/access';
import { errName, intArg, maxCharsArg, searchArgs, searchHashInput } from '../protocols/mailrest/common';

// The names this module has always exported, each re-exported from the module that now holds it.
/** System labels for the bridge's roles (Gmail has no archive label); the All Mail pseudo-folder's name. */
export { ALL_MAIL, GMAIL_ROLE_LABELS } from '../protocols/mailrest/gmail';

export function createGmailMailService(deps: AppDeps, sctx: ServiceContext): ReadMailService {
  const { cfg, log } = deps;
  const cid = sctx.correlationId;

  async function guarded<T>(op: string, fn: (api: LinkedApi) => Promise<T>): Promise<T> {
    if (cfg.effective['gmail.mail.read'] !== true) throw new BridgeError('disabled');
    try {
      return await fn(await openVault(deps, sctx, linkedAccountFor(cfg, 'gmail')));
    } catch (e) {
      if (e instanceof BridgeError) throw e;
      log.error('internal_error', { cid, reason: op, errName: errName(e) });
      throw new BridgeError('internal');
    }
  }

  return {
    listFolders: () => guarded('mail_list_folders', async (api): Promise<MailFolder[]> => {
      return runLinkedMailCall(deps, sctx, { tool: 'mail_list_folders', account: 'gmail', api }, (conn) => listGmailFolders(conn));
    }),

    search: (q: MailSearchQuery) => guarded('mail_search', async (api): Promise<Page<MailEnvelope>> => {
      const a = searchArgs(q);
      const qh = await queryHash(searchHashInput(a));
      return runLinkedMailCall(deps, sctx, { tool: 'mail_search', account: 'gmail', api }, (conn) => searchGmail(conn, a, qh, a.cursor));
    }),

    get: (id: string, o: { maxChars: number }) => guarded('mail_get', async (api): Promise<MailMessage> => {
      const gid = decodeGmailMessageId(id);
      const maxChars = maxCharsArg(o);
      return runLinkedMailCall(deps, sctx, { tool: 'mail_get', account: 'gmail', api }, (conn) => getGmailMessage(conn, gid, maxChars));
    }),

    getAttachment: (id: string, index: number, o: { maxChars: number }) => guarded('mail_get_attachment', async (api): Promise<AttachmentContent> => {
      const gid = decodeGmailMessageId(id);
      const idx = intArg(index, 'index', 0, 99);
      const maxChars = maxCharsArg(o);
      return runLinkedMailCall(deps, sctx, { tool: 'mail_get_attachment', account: 'gmail', api }, (conn) => getGmailAttachment(conn, gid, idx, maxChars));
    }),
  };
}
