// mail_* tools (DESIGN §7 tools 2–8). Thin adapters over MailService: the recipient gate, quotas, header hygiene
// and the Sent copy all live in the service; this layer only validates, calls and explains the outcome.
import type { McpServer } from '@modelcontextprotocol/server';
import type { z } from 'zod';
import type { ComposeRequest, SendResult } from '../../core/services';
import {
  Compose, ComposeSend, EmptyInput, MailGetAttachmentInput, MailGetInput, MailSearchInput, MailUpdateInput, normEmail,
} from '../schemas';
import { familyAvailable, READ_ONLY, registerBridgeTool, requireService, writeHints, type ToolDeps } from '../server';

/** Drops keys whose value is undefined (keeps service requests minimal). */
export function defined<T extends object>(o: T): T {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as T;
}

function composeRequest(i: z.output<typeof Compose>): ComposeRequest {
  return defined({
    to: i.to.map(normEmail),
    cc: i.cc?.map(normEmail),
    bcc: i.bcc?.map(normEmail),
    subject: i.subject,
    body: i.body,
    replyToId: i.replyToId,
    forwardId: i.forwardId,
    quoteOriginal: i.quoteOriginal,
  });
}

const DRAFT_REASON_TEXT: Record<string, string> = {
  not_allowlisted: 'some recipients are not on the owner\'s outbound allowlist',
  allowlist_invalid: 'the owner\'s outbound allowlist is misconfigured',
  daily_send_cap: 'the daily direct-send limit the owner has set has been reached for today',
};

/** The send result plus a plain statement of what happened (a draft instead of a send is expected, not an error). */
export function explainSend(r: SendResult): SendResult & { outcome: string } {
  if (r.disposition === 'sent') {
    const copy = r.sentCopySaved === false ? ' A copy could not be saved to Sent.' : '';
    return { ...r, outcome: `Sent.${copy}` };
  }
  const reason = r.gate.decision === 'draft' ? DRAFT_REASON_TEXT[r.gate.reason] ?? 'of the outbound safety policy' : 'of the outbound safety policy';
  return {
    ...r,
    outcome: `Not sent: saved as a draft for the owner to review in Apple Mail, because ${reason}. Nothing was delivered to anyone.`,
  };
}

export function registerMailTools(server: McpServer, t: ToolDeps): void {
  if (familyAvailable(t, 'mail.read', 'mail')) {
    registerBridgeTool(server, t, {
      name: 'mail_list_folders', title: 'List mail folders',
      description: 'List mail folders with their role and message and unread counts.',
      family: 'mail.read', annotations: READ_ONLY, input: EmptyInput, write: false,
      run: async () => ({ folders: await requireService(t, 'mail').listFolders() }),
    });
    registerBridgeTool(server, t, {
      name: 'mail_search', title: 'Search mail',
      description: 'Search one folder, newest first. Returns sender, recipients, subject, date, flags and a short snippet; use mail_get for the full text. Page with nextCursor.',
      family: 'mail.read', annotations: READ_ONLY, input: MailSearchInput, write: false,
      run: (i) => requireService(t, 'mail').search(defined({ ...i })),
    });
    registerBridgeTool(server, t, {
      name: 'mail_get', title: 'Read an email',
      description: 'Read one email as plain text (HTML converted) without marking it read. Lists attachments. Very large emails are returned truncated.',
      family: 'mail.read', annotations: READ_ONLY, input: MailGetInput, write: false,
      run: (i) => requireService(t, 'mail').get(i.id, { maxChars: i.maxChars }),
    });
    registerBridgeTool(server, t, {
      name: 'mail_get_attachment', title: 'Read an email attachment',
      description: 'Read a text-like attachment (plain text, HTML, calendar, CSV, JSON, attached email) as text. Binary attachments and attachments of emails over 4 MB are not supported.',
      family: 'mail.read', annotations: READ_ONLY, input: MailGetAttachmentInput, write: false,
      run: (i) => requireService(t, 'mail').getAttachment(i.id, i.index, { maxChars: i.maxChars }),
    });
  }

  if (familyAvailable(t, 'mail.write', 'mail')) {
    registerBridgeTool(server, t, {
      name: 'mail_update', title: 'Flag, move or trash emails',
      description: 'Mark emails read or unread, flag or unflag them, move them to a folder, or move them to Trash. Never deletes permanently. '
        + 'Moving messages into Drafts or Sent is refused by policy (gate_refused); moving them out works. '
        + 'iCloud empties Trash after about 30 days. A daily limit on moves to Trash (trash, or moveTo naming Trash) or on '
        + 'updates applies only if the owner has set one: past it the whole call is refused (daily_cap_reached; reason '
        + 'daily_trash_cap for the Trash limit) and nothing is moved. account_info shows today\'s usage (mailTrash, mailUpdates) '
        + 'and any limits (mailTrashPerDay, mailUpdatesPerDay; null = no limit).',
      family: 'mail.write', annotations: writeHints({ destructive: false, idempotent: true }), input: MailUpdateInput, write: true,
      run: (i) => requireService(t, 'mail').update(defined({ ids: i.ids, markRead: i.markRead, flagged: i.flagged, moveTo: i.moveTo, trash: i.trash })),
    });
    registerBridgeTool(server, t, {
      name: 'mail_draft', title: 'Save an email draft',
      description: 'Save a draft in Drafts for the owner to review and send from Apple Mail. Can reply to or forward an existing email.',
      family: 'mail.write', annotations: writeHints({ destructive: false }), input: Compose, write: true,
      run: (i) => requireService(t, 'mail').saveDraft(composeRequest(i)),
    });
  }

  if (familyAvailable(t, 'mail.send', 'mail')) {
    registerBridgeTool(server, t, {
      name: 'mail_send', title: 'Send an email (or draft if not allowlisted)',
      description: 'Send an email from the owner\'s address. If any recipient is not on the owner\'s allowlist, or the owner has set a daily send limit and today\'s is reached, the email is saved as a draft instead and the result says so.',
      family: 'mail.send', annotations: writeHints({ destructive: true, openWorld: true }), input: ComposeSend, write: true,
      run: async (i) => {
        const r = explainSend(await requireService(t, 'mail').send(composeRequest(i)));
        t.deps.log.info('gate', { cid: t.scope.correlationId, tool: 'mail_send', decision: r.gate.decision, ...(r.gate.decision === 'draft' ? { reason: r.gate.reason } : {}) });
        return r;
      },
    });
  }
}
