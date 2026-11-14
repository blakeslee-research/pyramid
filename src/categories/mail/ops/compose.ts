// The mail category's compose operations: save a draft (mail_draft) and send (mail_send, with its own draft fallback).
// CATEGORY code (D4c-mail plan §2.1 rule 1 "move, don't rewrite", §2.3, §2.4): the orchestration of the old mail
// service (src/mail/service.ts at commit 20dd784: saveDraft, send and their helpers loadOriginal, compose, storeDraft,
// appendWithHint's hint, saveSentCopy, checkedRecipients) moved statement by statement over a checked mail connector
// (provider work) and the call context (composition, quotas, the outbound decision, submission, single-use claims), in
// that service's order, with its refusals, hints, results and log lines. That version of the service is kept as the test
// oracle test/oracle/mail-service-head.ts; "service.ts:N" below is line N of it at commit 20dd784.
//
// What each step became (service.ts line numbers at commit 20dd784):
//  - s.roleFolder('drafts') (:889, :402)          → conn.resolveContainer({role: 'drafts'})
//  - s.folders() in send (:904)                     → conn.listContainers({counts: false})
//  - examineRef + fetchSize + fetchBody (:366-374)  → conn.fetchMessage(local, {mode: 'original', field})
//  - originalFromParsed(parseMessage(…)) (:375)     → here, unchanged
//  - composeMessage with uuid and clock (:379-387)  → ctx.compose(mode, request) (one uuid and clock per call)
//  - decideRecipientsFor(policy, envelope) (:911)   → here, over ctx.policy
//  - sendAllowedToday() (:912)                      → ctx.quotaAllows('send', 1)
//  - consumeDaily('drafts', 1, cap) (:403)           → ctx.quota('drafts', 1)
//  - checkedRecipients (:440-451)                   → here, unchanged
//  - submitSmtp (:918)                              → ctx.outbound({kind: 'email', recipients}), then ctx.send({message})
//  - appendWithHint's APPEND (:390-398, :404)        → conn.saveDraft (the "check Drafts" hint stays here)
//  - state.claimOnce / releaseOnce (:415, :425)     → ctx.claimOnce / ctx.releaseOnce
//  - s.imap.append(Sent, \Seen) (:420)               → conn.saveSentCopy
// The three log lines of the send path keep the old service's exact form (level, event, every field, the correlation
// id): the contract's ToolLog cannot express them (no level, no `upstream`, no `code`), so the facade passes the
// service context's logger and correlation id as MailOpsTrace.
import { normalizeAddress } from '../../../core/address';
import { BridgeError } from '../../../core/errors';
import { decideRecipientsFor, isAllowlistedFor, type RecipientGate } from '../../../core/gate';
import type { MessageId } from '../../../core/ids';
import { LIMITS } from '../../../core/limits';
import type { Logger } from '../../../core/log';
import type { DraftResult, SendResult } from '../../../core/services';
import type {
  CallContext, CallPolicy, Checked, ComposedMessage, ComposeOriginal, ComposeRequest, LocalId, MailCapability,
} from '../../../gateway/contract';
import { originalFromParsed } from '../../../protocols/mime/compose';
import { parseMessage } from '../../../protocols/mime/parse';
import type { MailConnector } from '../dto';

/** The call context a mail operation receives. */
export type MailCallContext = CallContext<MailCapability>;
/** The checked mail connector a mail operation receives. */
export type CheckedMailConnector = Checked<MailConnector>;

/** The service context's logger and correlation id (ServiceContext.log and .correlationId), for log lines the contract's ToolLog
 *  cannot carry exactly. */
export interface MailOpsTrace {
  readonly log: Logger;
  readonly cid: string;
}

/** A message reference exactly as the facade's validator (src/mail/service.ts messageIdArg) returns it. */
export interface MailMessageRef {
  readonly id: MessageId;
  readonly mailbox: string;
  readonly uidValidity: number;
  readonly uid: number;
}

/** A compose request exactly as the facade's validator (src/mail/service.ts composeArg) returns it: addresses bare and normalized,
 *  every field re-validated, at most one of reply and forward. */
export interface MailComposeArgs {
  readonly to: readonly string[];
  readonly cc?: readonly string[];
  readonly bcc?: readonly string[];
  readonly subject: string;
  readonly body: string;
  readonly reply?: MailMessageRef;
  readonly forward?: MailMessageRef;
  readonly quoteOriginal?: boolean;
}

/** The outcome_unknown hint of a send whose SMTP answer was lost after the message was transmitted (SEC-38). The old
 *  service's uncertainSendHint (service.ts:93-97 at commit 20dd784), moved: the facade re-exports it. */
export function uncertainSendHint(messageIdHeader: string): string {
  return `The message ${messageIdHeader} may or may not have been delivered. Do not retry it automatically. The Sent folder `
    + 'will not contain a copy either way (the bridge saves one only after a confirmed send), so its absence proves nothing. '
    + 'Retrying with the same idempotencyKey keeps returning this state; tell the owner, who can ask the recipients.';
}

/** The mail tools' legacy message-id prefix: a message id is `m1.` followed by its message LocalId (local-id.ts). */
const MESSAGE_ID_PREFIX = 'm1.';

function errName(e: unknown): string {
  return e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
    ? (e as { constructor: { name: string } }).constructor.name : typeof e;
}

/** The message LocalId of a validated reference: its id without `m1.` (the connector decodes exactly the mailbox,
 *  UIDVALIDITY and UID the old service's examineRef used). */
function messageLocal(ref: MailMessageRef, field: 'replyToId' | 'forwardId'): LocalId {
  if (typeof ref.id !== 'string' || !ref.id.startsWith(MESSAGE_ID_PREFIX) || ref.id.length === MESSAGE_ID_PREFIX.length) {
    throw new BridgeError('invalid_input', { field });
  }
  return ref.id.slice(MESSAGE_ID_PREFIX.length) as LocalId;
}

/** The original of a reply or forward, parsed as untrusted data (partial parse above 4 MiB). Old service.ts:366-376. */
async function loadOriginal(conn: CheckedMailConnector, req: MailComposeArgs): Promise<ComposeOriginal | undefined> {
  const ref = req.reply ?? req.forward;
  if (ref === undefined) return undefined;
  const field = req.reply !== undefined ? 'replyToId' : 'forwardId';
  const got = await conn.fetchMessage(messageLocal(ref, field), { mode: 'original', field });
  if (got.mode !== 'original') throw new BridgeError('upstream_unavailable', { reason: 'connector_output_invalid' });
  return originalFromParsed(await parseMessage(got.bytes, { sizeBytes: got.sizeBytes, maxChars: LIMITS.composeBodyMax }));
}

/** What ctx.compose is asked for: the old service's composeMessage input without mode, from, now and uuid (service.ts:379-387). */
function composeRequest(req: MailComposeArgs, orig: ComposeOriginal | undefined): ComposeRequest {
  return {
    to: req.to,
    ...(req.cc !== undefined ? { cc: req.cc } : {}),
    ...(req.bcc !== undefined ? { bcc: req.bcc } : {}),
    subject: req.subject,
    body: req.body,
    ...(req.reply !== undefined && orig !== undefined ? { reply: orig } : {}),
    ...(req.forward !== undefined && orig !== undefined ? { forward: orig } : {}),
    ...(req.quoteOriginal !== undefined ? { quoteOriginal: req.quoteOriginal } : {}),
  };
}

/** Saves `draft` in the Drafts role folder (\Seen \Draft) after consuming the drafts quota; a lost completion is
 *  outcome_unknown with a hint naming where to look for the Message-ID. Old service.ts:390-406. */
async function storeDraft(ctx: MailCallContext, conn: CheckedMailConnector, draft: ComposedMessage): Promise<MessageId | null> {
  if (conn.saveDraft === undefined) throw new BridgeError('unsupported', { reason: 'capability_missing' });
  const drafts = await conn.resolveContainer({ role: 'drafts' });
  await ctx.quota('drafts', 1);
  let appended: { readonly local: LocalId | null };
  try {
    appended = await conn.saveDraft(draft, { container: { local: drafts.local } });
  } catch (e) {
    if (e instanceof BridgeError && e.code === 'outcome_unknown') {
      throw new BridgeError('outcome_unknown', { ...e.detail, hint: `check Drafts for ${draft.messageIdHeader}` });
    }
    throw e;
  }
  return appended.local === null ? null : `${MESSAGE_ID_PREFIX}${appended.local}`;
}

/**
 * After a confirmed submission: APPEND the submitted bytes to Sent with \Seen, at most once per Message-ID (claimOnce).
 * Best effort: never throws, never causes a re-send; false when the copy could not be confirmed. A definite failure of
 * the append frees the claim; an unknown outcome keeps it (the copy may exist). Old service.ts:412-433.
 */
async function saveSentCopy(ctx: MailCallContext, conn: CheckedMailConnector, sent: ComposedMessage, trace: MailOpsTrace): Promise<boolean> {
  const { log, cid } = trace;
  try {
    if (conn.saveSentCopy === undefined) throw new BridgeError('unsupported', { reason: 'capability_missing' });
    const folder = await conn.resolveContainer({ role: 'sent' });
    if (!(await ctx.claimOnce('sent-append', sent.messageIdHeader))) {
      log.warn('upstream', { cid, upstream: 'imap', reason: 'sent_copy_claimed' });
      return false;
    }
    try {
      await conn.saveSentCopy(sent, { container: { local: folder.local } });
      return true;
    } catch (e) {
      // A definite refusal frees the claim; an unknown outcome keeps it (the copy may exist).
      if (!(e instanceof BridgeError && e.code === 'outcome_unknown')) {
        await ctx.releaseOnce('sent-append', sent.messageIdHeader).catch(() => undefined);
      }
      throw e;
    }
  } catch (e) {
    log.warn('upstream', { cid, upstream: 'imap', reason: 'sent_copy_failed', code: e instanceof BridgeError ? e.code : errName(e) });
    return false;
  }
}

/**
 * Defence in depth right before submission: the gate's list must be non-empty, ≤ maxRecipients, bare normalized, every
 * entry allowlisted by the same policy the gate used (a valid list, draft-only off), and exactly the composed envelope.
 * Anything else → internal{gate_mismatch}, nothing is sent. Old service.ts:440-451, unchanged.
 */
function checkedRecipients(policy: CallPolicy, gateRecipients: readonly string[], envelope: readonly string[]): string[] {
  const mismatch = (): BridgeError => new BridgeError('internal', { reason: 'gate_mismatch' });
  if (policy.allowlist.invalid !== false || policy.draftOnly !== false) throw mismatch();
  const env = new Set(envelope);
  const out: string[] = [];
  for (const r of gateRecipients) {
    if (typeof r !== 'string' || normalizeAddress(r) !== r || !isAllowlistedFor(policy, r) || !env.has(r) || out.includes(r)) throw mismatch();
    out.push(r);
  }
  if (out.length === 0 || out.length > LIMITS.maxRecipients || out.length !== env.size) throw mismatch();
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------
// The operations

/**
 * mail_draft (old service.ts:884-895, inside the session): fail early without a Drafts folder; the original of a reply or
 * forward; the draft composed in this call; Drafts again (served from the session's memo), the drafts quota, the append.
 * `trace` is unused here; it is taken so every mail operation has one signature.
 */
export async function mailDraft(ctx: MailCallContext, conn: CheckedMailConnector, req: MailComposeArgs, trace: MailOpsTrace): Promise<DraftResult> {
  void trace;
  await conn.resolveContainer({ role: 'drafts' });   // fail before any work when there is no Drafts folder
  const orig = await loadOriginal(conn, req);
  const draft = ctx.compose('draft', composeRequest(req, orig));
  const draftId = await storeDraft(ctx, conn, draft);
  return { draftId, messageIdHeader: draft.messageIdHeader };
}

/**
 * mail_send (old service.ts:897-935, inside the session). The folder view is read first, as it was there (it loads the session's
 * folder memo, so the Sent and Drafts resolutions after it need no I/O). The message is composed exactly as it would be
 * submitted, and its envelope (To + Cc + Bcc after reply defaults) is what the gate decides on. A send needs the gate's
 * yes and the daily send cap's; it is then re-checked against the policy, recorded as this call's outbound decision and
 * submitted; a confirmed send gets a best-effort Sent copy. Otherwise the message is saved as a draft (the Bcc header kept,
 * the same Message-ID and Date as the send form, because the call context composes both with one uuid and clock).
 */
export async function mailSend(ctx: MailCallContext, conn: CheckedMailConnector, req: MailComposeArgs, trace: MailOpsTrace): Promise<SendResult> {
  const { log, cid } = trace;
  const policy = ctx.policy;
  await conn.listContainers({ counts: false });
  const orig = await loadOriginal(conn, req);
  // No recipients at all → invalid_input{to} (ctx.compose, as the old service's composeMessage).
  const sendForm = ctx.compose('send', composeRequest(req, orig));
  let gate: RecipientGate = decideRecipientsFor(policy, [...sendForm.envelopeRecipients]);
  if (gate.decision === 'send' && !(await ctx.quotaAllows('send', 1))) {
    gate = { decision: 'draft', reason: 'daily_send_cap', notAllowlisted: [] };
  }
  if (gate.decision === 'send') {
    const recipients = checkedRecipients(policy, gate.recipients, sendForm.envelopeRecipients);
    ctx.outbound({ kind: 'email', recipients: [...recipients] });
    try {
      await ctx.send({ message: sendForm });
    } catch (e) {
      // The Sent copy is written only after a confirmed send, so "check Sent" would mislead (P-2).
      if (e instanceof BridgeError && e.code === 'outcome_unknown') {
        throw new BridgeError('outcome_unknown', { ...e.detail, hint: uncertainSendHint(sendForm.messageIdHeader) });
      }
      throw e;
    }
    log.info('upstream', { cid, upstream: 'smtp', reason: 'sent', count: recipients.length });
    const sentCopySaved = await saveSentCopy(ctx, conn, sendForm, trace);
    return { disposition: 'sent', gate: { decision: 'send', recipients }, messageIdHeader: sendForm.messageIdHeader, draftId: null, sentCopySaved };
  }
  // Saved as a draft instead of sent (the Bcc header is kept so the owner sees every intended recipient).
  const draft = ctx.compose('draft', composeRequest(req, orig));
  const draftId = await storeDraft(ctx, conn, draft);
  return { disposition: 'draft', gate, messageIdHeader: draft.messageIdHeader, draftId, sentCopySaved: null };
}
