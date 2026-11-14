// FROZEN ORACLE - NEVER EDIT THIS FILE.
//
// What it is: a byte copy of src/mail/service.ts as it was at commit 20dd784 (D4c-mail-1), the last version of the mail
// service before it became a facade over the call context, the mail category operations and the IMAP connector. Only the
// relative import specifiers differ from that file (so it resolves from test/oracle/); every other byte below the end
// marker is the original. test/unit/oracle/mail-service-head.test.ts pins it: it strips this header, undoes the specifier
// change, and compares the result with the sha256 of `git show 20dd784:src/mail/service.ts`; any edit to the body fails it.
//
// What it is for: the 'today' side of the differential tests. test/unit/mail/facade-differential.test.ts drives this
// service and the facade (src/mail/service.ts) through identical IMAP, SMTP and state worlds and compares everything
// observable; the connector, operation, presenter and call-context tests compare the new code against it too. It is test
// code: nothing under src/ may import it (the pin test checks that no file under src/ imports anything under test/).
//
// When it goes: delete it together with the differential tests when the tool-surface phase (P6) replaces the legacy tool
// behaviour this copy defines.
// ===== end of the oracle header; below: src/mail/service.ts at 20dd784, byte for byte except relative import specifiers =====
// MailService (DESIGN §6.7, §7 tools 2–8, §9.1–§9.3). No Workers-runtime module imports and no value import of
// core/egress.ts (the Node integration tests load this module); every connection goes through ./session.
//
// Security properties enforced here, whatever the caller (the MCP tool layer, or anything else) does:
//  - family flags: reads need mail.read, flag/move/draft need mail.write, send needs mail.send; otherwise `disabled`;
//  - every input is re-validated before any I/O (ids, folders, search terms, dates, limits, addresses, sizes);
//  - outbound gate (§6.9 rule 1, SEC-18): the composed message's final envelope (To + Cc + Bcc after reply defaults,
//    which come from the attacker-controlled original) goes through the policy-based recipient decision
//    (decideRecipientsFor, over the resolved policy); SMTP is used if and only if EVERY recipient is allowlisted, the
//    allowlist is valid, the policy is not draft-only and the daily send cap (only when the policy sets one) permits,
//    and then RCPT TO is sent for exactly the gate's list (re-checked against the policy and the envelope right
//    before submission).
//    Otherwise the message is saved in Drafts and the result says so. A DO failure on the way fails closed (no send);
//  - replies and forwards derive recipients, subject and threading headers only through composeMessage (header hygiene,
//    bare addresses, Message-ID syntax checks, SEC-44); nothing from the original reaches the gate any other way;
//  - reads use EXAMINE and BODY.PEEK only (never \Seen); trash is a move to the Trash role folder, never permanent
//    deletion (SEC-21); a move within one folder is a no-op; nothing is ever moved INTO Drafts or Sent (review D-2:
//    the owner sends what is in Drafts, so a planted "draft" would bypass the outbound gate);
//  - `remove` moves to the Archive role folder, or to Trash if the owner chose Trash on the owner page (Durable Object
//    `control.mail_remove_to`, read only for `remove`). Drafts go to Trash; a message already in Trash is left there,
//    and so is one already in Archive when removed mail goes to Archive; a missing Archive folder is refused before
//    any quota or write. Nothing is ever deleted permanently,
//    and nothing goes to Trash unless `trash`, a `moveTo` naming Trash, the owner's Trash setting or a draft put it there;
//  - daily caps (SEC-22), each optional (the resolved policy's caps, none = no cap): send, drafts and mail-updates per UTC day in
//    the DO, plus mail-trash (messages moved into Trash by either route, charged before the move: iCloud empties Trash
//    after ~30 days). A configured cap fails closed on a DO failure; with no cap the action is only counted (best
//    effort: a failure to count never blocks it). IMAP logins per minute (always limited) in ./session;
//  - a lost write is outcome_unknown, never retried here (SEC-38); a lost SMTP transaction says the message may or may
//    not have been delivered and that Sent will not hold a copy either way (it is written only after a confirmed
//    send); a failed Sent copy never re-sends and never turns a completed send into an error;
//  - capability split: mail_send (mail.send) includes its own draft fallback, as §7 tool 8 specifies ("Send an email
//    (or draft if not allowlisted)"), so it saves a draft even when mail.write (mail_draft, mail_update) is off;
//  - every content field leaves as UntrustedText or a sanitized string, with per-field caps (SEC-30, SEC-36).
import { normalizeAddress } from '../../src/core/address';
import type { DailyCap, Family } from '../../src/core/config';
import { untrusted } from '../../src/core/content';
import type { AppDeps, ServiceContext } from '../../src/core/context';
import { BridgeError, type ErrorCode } from '../../src/core/errors';
import { decideRecipientsFor, isAllowlistedFor, type RecipientGate } from '../../src/core/gate';
import { capFor, type EffectivePolicy } from '../../src/core/policy';
import { requireBindingPolicy } from '../../src/config/binding-policy';
import { decodeCursor, decodeMessageId, encodeCursor, encodeMessageId, ID_PATTERNS, queryHash, type MessageId } from '../../src/core/ids';
import { LIMITS } from '../../src/core/limits';
import type {
  AttachmentContent, ComposeRequest, DraftResult, EmailAddress, MailEnvelope, MailFolder, MailMessage, MailSearchQuery,
  MailRemoval, MailService, MailUpdateRequest, MailUpdateResult, Page, SendResult,
} from '../../src/core/services';
import { stateCall, type MailRemoveTarget, type QuotaResult } from '../../src/core/state';
import { internalDateToIso, toMailFlags, type AppendFlag, type AppendResult, type MessageSummary, type SearchCriteria, type SelectedMailbox, type StoreFlag } from '../../src/protocols/imap/client';
import { isSelectable, roleOf, sameFolder } from '../../src/protocols/imap/folders';
import { composeMessage, originalFromParsed, type ComposeResult, type OriginalMessage } from '../../src/protocols/mime/compose';
import { extractAttachment, isFullParse, parseHeaderFields, parseMessage, snippetFromPartial } from '../../src/protocols/mime/parse';
import { submitSmtp, withImapSession, type FolderView, type ImapSession, type WriteImapSession } from '../../src/mail/session';

/** Addresses returned per field: search listings and mail_get (bounded so one hostile message cannot blow the cap). */
export const LIST_ADDRESSES_MAX = 20;
export const GET_ADDRESSES_MAX = 50;
/** mail_get_attachment accepts indexes 0–99, so at most 100 attachments are listed. */
export const ATTACHMENTS_LISTED_MAX = 100;
/** mail_list_folders: more folders than this → too_large; STATUS (fresh counts) for at most STATUS_MAX of them. */
export const FOLDERS_LISTED_MAX = 1_000;
export const STATUS_MAX = 200;
/** STATUS calls stop when less than this budget is left (counts become null). */
const STATUS_RESERVE_MS = 5_000;
/** claimOnce('sent-append', Message-ID) lifetime (§7 tool 8). */
export const SENT_CLAIM_TTL_SEC = 604_800;
/** Largest mailbox name inside a MessageId (ids carry ≤ 700 b64url chars). */
const MAX_MAILBOX_UTF8_BYTES = 525;

/** mail_update may never move messages into these (review D-2): see refuseProtectedDestination. */
const PROTECTED_ROLES = ['drafts', 'sent'] as const;
const PROTECTED_FLAGS: ReadonlySet<string> = new Set(['\\drafts', '\\sent']);
const PROTECTED_NAMES: ReadonlySet<string> = new Set(['drafts', 'sent', 'sent messages']);
export const PROTECTED_FOLDER_HINT = 'Messages cannot be moved into Drafts or Sent: the owner sends what is in Drafts, so only '
  + 'drafts the bridge writes itself (mail_draft, mail_send) may appear there. Moving messages out of those folders works.';

/** Trash cap (optional LIMIT_MAIL_TRASH_PER_DAY): what a moved-to-Trash message is recognised by, and the refusal's detail. */
const TRASH_FLAG = '\\trash';
const TRASH_NAMES: ReadonlySet<string> = new Set(['trash', 'deleted messages']);
export const TRASH_CAP_REASON = 'daily_trash_cap';
export const TRASH_CAP_HINT = 'The owner has set a daily limit on moving messages to Trash and today\'s limit is reached, so nothing '
  + 'was moved. Marking or flagging messages and moving them to other folders still work. Tell the owner if more messages need '
  + 'to go to Trash today.';

/** `remove` refusals (owner decision 45): unsupported{folder_role_missing, field: 'remove'} with these hints, before any quota or write. */
export const REMOVE_ARCHIVE_MISSING_HINT = 'The owner has chosen Archive for removed mail, but this iCloud account has no usable Archive '
  + 'folder, so nothing was moved or changed. Do not use trash instead unless the owner explicitly asks for Trash. Tell the owner: '
  + 'they can create a folder named Archive in iCloud Mail, or choose Trash for removed mail on the bridge\'s owner page.';
export const REMOVE_TRASH_MISSING_HINT = 'This iCloud account has no Trash folder, so nothing was moved or changed. Tell the owner.';
const DRAFTS_FLAG = '\\drafts';

/** The outcome_unknown hint of a send whose SMTP answer was lost after the message was transmitted (SEC-38). */
export function uncertainSendHint(messageIdHeader: string): string {
  return `The message ${messageIdHeader} may or may not have been delivered. Do not retry it automatically. The Sent folder `
    + 'will not contain a copy either way (the bridge saves one only after a confirmed send), so its absence proves nothing. '
    + 'Retrying with the same idempotencyKey keeps returning this state; tell the owner, who can ask the recipients.';
}

const SEARCH_KEYS = ['folder', 'from', 'to', 'subject', 'text', 'since', 'before', 'unreadOnly', 'flaggedOnly', 'limit', 'cursor', 'includeSnippets'] as const;
const UPDATE_KEYS = ['ids', 'markRead', 'flagged', 'moveTo', 'trash', 'remove'] as const;
const COMPOSE_KEYS = ['to', 'cc', 'bcc', 'subject', 'body', 'replyToId', 'forwardId', 'quoteOriginal'] as const;

/** Single-line input: no C0/C1 control at all. */
const LINE_BAD_RE = /[\u0000-\u001f\u007f-\u009f]/;
/** Multi-line input: C0/C1 controls except TAB and LF. */
const TEXT_BAD_RE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/;
const DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const encoder = new TextEncoder();

const invalid = (field: string): BridgeError => new BridgeError('invalid_input', { field });

interface MessageRef { id: MessageId; mailbox: string; uidValidity: number; uid: number }
interface ComposeArgs {
  to: string[]; cc?: string[]; bcc?: string[]; subject: string; body: string;
  reply?: MessageRef; forward?: MessageRef; quoteOriginal?: boolean;
}
interface UpdateArgs { refs: MessageRef[]; markRead?: boolean; flagged?: boolean; moveTo?: string; trash: boolean; remove: boolean }
type UpdateItem = MailUpdateResult['results'][number];

// ---------------------------------------------------------------------------------------------
// Input re-validation (independent of the tool layer's zod schemas; nothing here does I/O)

function errName(e: unknown): string {
  return e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
    ? (e as { constructor: { name: string } }).constructor.name : typeof e;
}

function objectArg(v: unknown, field: string, keys: readonly string[]): Record<string, unknown> {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) throw invalid(field);
  for (const k of Object.keys(v)) if (!keys.includes(k)) throw invalid(k);
  return v as Record<string, unknown>;
}

function lineArg(v: unknown, field: string, max: number, min = 0): string {
  if (typeof v !== 'string' || v.length < min || v.length > max || LINE_BAD_RE.test(v)) throw invalid(field);
  return v;
}

function optLine(v: unknown, field: string, max: number): string | undefined {
  return v === undefined ? undefined : lineArg(v, field, max);
}

function textArg(v: unknown, field: string, max: number): string {
  if (typeof v !== 'string' || v.length > max || TEXT_BAD_RE.test(v)) throw invalid(field);
  return v;
}

function boolArg(v: unknown, field: string): boolean | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== 'boolean') throw invalid(field);
  return v;
}

function intArg(v: unknown, field: string, min: number, max: number): number {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < min || v > max) throw invalid(field);
  return v;
}

/** 'YYYY-MM-DD' naming a real calendar date (years 1–9999). */
function dateArg(v: unknown, field: string): string | undefined {
  if (v === undefined) return undefined;
  const m = typeof v === 'string' ? DATE_RE.exec(v) : null;
  if (m === null) throw invalid(field);
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const t = new Date(Date.UTC(2000, mo - 1, d));
  t.setUTCFullYear(y);
  if (y < 1 || mo < 1 || mo > 12 || t.getUTCFullYear() !== y || t.getUTCMonth() !== mo - 1 || t.getUTCDate() !== d) throw invalid(field);
  return v as string;
}

/** A MessageId whose mailbox name can be sent safely (no controls, fits an id); else invalid_input{field}. */
function messageIdArg(v: unknown, field: string): MessageRef {
  if (typeof v !== 'string') throw invalid(field);
  let d: { mailbox: string; uidValidity: number; uid: number };
  try {
    d = decodeMessageId(v);
  } catch {
    throw invalid(field);
  }
  if (LINE_BAD_RE.test(d.mailbox) || encoder.encode(d.mailbox).byteLength > MAX_MAILBOX_UTF8_BYTES) throw invalid(field);
  return { id: v, ...d };
}

/** A recipient list: ≤ maxRecipients entries, each a valid address (returned normalized: bare, lowercase). */
function addressListArg(v: unknown, field: 'to' | 'cc' | 'bcc'): string[] {
  if (!Array.isArray(v) || v.length > LIMITS.maxRecipients) throw invalid(field);
  return v.map((a) => {
    const n = typeof a === 'string' && a.length <= 254 ? normalizeAddress(a) : null;
    if (n === null) throw invalid(field);
    return n;
  });
}

function composeArg(r: unknown): ComposeArgs {
  const o = objectArg(r, 'request', COMPOSE_KEYS);
  const to = addressListArg(o.to, 'to');
  const cc = o.cc === undefined ? undefined : addressListArg(o.cc, 'cc');
  const bcc = o.bcc === undefined ? undefined : addressListArg(o.bcc, 'bcc');
  if (to.length + (cc?.length ?? 0) + (bcc?.length ?? 0) > LIMITS.maxRecipients) throw invalid('to');
  const subject = lineArg(o.subject, 'subject', LIMITS.subjectMax);
  const body = textArg(o.body, 'body', LIMITS.composeBodyMax);
  const reply = o.replyToId === undefined ? undefined : messageIdArg(o.replyToId, 'replyToId');
  const forward = o.forwardId === undefined ? undefined : messageIdArg(o.forwardId, 'forwardId');
  if (reply !== undefined && forward !== undefined) throw invalid('forwardId');
  const quoteOriginal = boolArg(o.quoteOriginal, 'quoteOriginal');
  return {
    to, ...(cc !== undefined ? { cc } : {}), ...(bcc !== undefined ? { bcc } : {}), subject, body,
    ...(reply !== undefined ? { reply } : {}), ...(forward !== undefined ? { forward } : {}),
    ...(quoteOriginal !== undefined ? { quoteOriginal } : {}),
  };
}

function updateArg(r: unknown): UpdateArgs {
  const o = objectArg(r, 'request', UPDATE_KEYS);
  if (!Array.isArray(o.ids) || o.ids.length < 1 || o.ids.length > LIMITS.mailUpdateMaxIds) throw invalid('ids');
  const refs = o.ids.map((x) => messageIdArg(x, 'ids'));
  if (new Set(refs.map((x) => x.id)).size !== refs.length) throw invalid('ids');
  const markRead = boolArg(o.markRead, 'markRead');
  const flagged = boolArg(o.flagged, 'flagged');
  const trash = boolArg(o.trash, 'trash') === true;
  const moveTo = o.moveTo === undefined ? undefined : lineArg(o.moveTo, 'moveTo', 200, 1);
  if (moveTo !== undefined && trash) throw invalid('moveTo');
  const remove = boolArg(o.remove, 'remove') === true;
  if (remove && (trash || moveTo !== undefined)) throw invalid('remove');
  if (markRead === undefined && flagged === undefined && moveTo === undefined && !trash && !remove) throw invalid('action');
  return {
    refs, trash, remove, ...(markRead !== undefined ? { markRead } : {}), ...(flagged !== undefined ? { flagged } : {}),
    ...(moveTo !== undefined ? { moveTo } : {}),
  };
}

function capAddresses(list: readonly EmailAddress[], max: number): EmailAddress[] {
  return list.slice(0, max).map((a) => ({ name: a.name, address: a.address }));
}

/** encodeMessageId, or null when the server handed back something that cannot form an id. */
function messageIdOrNull(mailbox: string, uidValidity: number | null, uid: number | undefined): MessageId | null {
  if (uidValidity === null || uid === undefined) return null;
  try {
    return encodeMessageId(mailbox, uidValidity, uid);
  } catch {
    return null;
  }
}

function groupByMailbox(refs: readonly MessageRef[]): Map<string, MessageRef[]> {
  const groups = new Map<string, MessageRef[]>();
  for (const ref of refs) {
    const g = groups.get(ref.mailbox);
    if (g === undefined) groups.set(ref.mailbox, [ref]);
    else g.push(ref);
  }
  return groups;
}

// ---------------------------------------------------------------------------------------------

export function createMailService(deps: AppDeps, sctx: ServiceContext): MailService {
  const { cfg, state } = deps;
  const log = sctx.log;
  const cid = sctx.correlationId;

  /** Every failure leaves as a BridgeError; anything else becomes `internal` (only the constructor name is logged). */
  async function guarded<T>(op: string, fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (e) {
      if (e instanceof BridgeError) throw e;
      log.error('internal_error', { cid, reason: op, errName: errName(e) });
      throw new BridgeError('internal');
    }
  }

  function requireFamily(f: Family): { address: string } {
    if (cfg.effective[f] !== true || cfg.mail === null) throw new BridgeError('disabled');
    const address = normalizeAddress(cfg.mail.address);
    if (address === null) throw new BridgeError('disabled');
    return { address };
  }

  /**
   * The mail binding's effective policy (GATEWAY-DESIGN §8), resolved once per instance. Called by every write and
   * send method after input validation and before any I/O: no policy → internal{policy_unavailable}, read-only →
   * disabled{read_only}, and nothing is sent, saved or changed. Reads never call it.
   */
  let resolvedPolicy: EffectivePolicy | null = null;
  function writePolicy(): EffectivePolicy {
    if (resolvedPolicy === null) resolvedPolicy = requireBindingPolicy(deps, 'mail');
    return resolvedPolicy;
  }

  // ----- daily caps (DO). A configured cap fails closed when the DO fails; with no cap (null) the action is only
  // counted, and a failure to count is logged and never blocks it. -----

  /** No cap configured: add `amount` to today's usage so the owner still sees the volume (best effort). */
  async function countOnly(key: 'send' | 'drafts' | 'mail-updates' | 'mail-trash', amount: number): Promise<void> {
    try {
      await state.countQuota(key, amount);
    } catch (e) {
      log.warn('quota', { cid, reason: key, decision: 'count_failed', errName: errName(e) });
    }
  }

  async function quota(key: 'send' | 'drafts' | 'mail-updates' | 'mail-trash', amount: number, limit: number): Promise<QuotaResult> {
    try {
      return await state.consumeQuota(key, amount, limit, 'utc-day');
    } catch (e) {
      log.error('quota', { cid, reason: key, errName: errName(e) });
      throw new BridgeError('internal', { reason: 'state_unavailable' });
    }
  }

  async function consumeDaily(key: 'drafts' | 'mail-updates' | 'mail-trash', amount: number, limit: DailyCap,
    detail: { reason?: string; hint?: string } = {}): Promise<void> {
    if (limit === null) {
      await countOnly(key, amount);
      return;
    }
    const r = await quota(key, amount, limit);
    if (r?.allowed !== true) {
      log.warn('quota', { cid, reason: key, count: Number(r?.used) });
      throw new BridgeError('daily_cap_reached', { ...detail, limit: typeof r?.limit === 'number' ? r.limit : limit });
    }
  }

  /** One unit of today's send quota; refused → false (the caller saves a draft instead). No cap → counted, always true. */
  async function sendAllowedToday(): Promise<boolean> {
    const limit = capFor(writePolicy(), 'send');
    if (limit === null) {
      await countOnly('send', 1);
      return true;
    }
    const r = await quota('send', 1, limit);
    if (r?.allowed === true) return true;
    log.warn('quota', { cid, reason: 'send', count: Number(r?.used) });
    return false;
  }

  // ----- IMAP helpers -----

  /** EXAMINE the id's mailbox, requiring the id's UIDVALIDITY (else stale_id). A missing mailbox → not_found. */
  async function examineRef(s: ImapSession, ref: MessageRef, field?: string): Promise<SelectedMailbox> {
    try {
      return await s.imap.examine(ref.mailbox, { expectUidValidity: ref.uidValidity });
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'not_found') {
        await s.forgetFolders();
        throw new BridgeError('not_found', field !== undefined ? { field } : { reason: 'mailbox' });
      }
      if (e instanceof BridgeError && e.code === 'stale_id' && field !== undefined) throw new BridgeError('stale_id', { field });
      throw e;
    }
  }

  /** EXAMINE a folder resolved from user input (a vanished folder invalidates the folder cache). */
  async function examineFolder(s: ImapSession, mailbox: string, expectUidValidity?: number): Promise<SelectedMailbox> {
    try {
      return await s.imap.examine(mailbox, expectUidValidity !== undefined ? { expectUidValidity } : {});
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'not_found') await s.forgetFolders();
      throw e;
    }
  }

  /** The original of a reply or forward, parsed as untrusted data (partial parse above 4 MiB). */
  async function loadOriginal(s: ImapSession, req: ComposeArgs): Promise<OriginalMessage | undefined> {
    const ref = req.reply ?? req.forward;
    if (ref === undefined) return undefined;
    const field = req.reply !== undefined ? 'replyToId' : 'forwardId';
    await examineRef(s, ref, field);
    const size = await s.imap.fetchSize(ref.uid);
    if (size === null) throw new BridgeError('not_found', { field });
    const raw = await s.imap.fetchBody(ref.uid, isFullParse(size) ? {} : { partialBytes: LIMITS.partialFetchBytes });
    if (raw === null) throw new BridgeError('not_found', { field });
    return originalFromParsed(await parseMessage(raw, { sizeBytes: size, maxChars: LIMITS.composeBodyMax }));
  }

  /** composeMessage with the fixed sender; the same uuid and clock give the send and draft forms one Message-ID. */
  function compose(mode: 'send' | 'draft', from: string, req: ComposeArgs, orig: OriginalMessage | undefined, uuid: string, now: number): ComposeResult {
    return composeMessage({
      mode, from, to: req.to, cc: req.cc, bcc: req.bcc, subject: req.subject, body: req.body,
      reply: req.reply !== undefined ? orig : undefined,
      forward: req.forward !== undefined ? orig : undefined,
      quoteOriginal: req.quoteOriginal,
      now, uuid: () => uuid,
    });
  }

  /** APPEND; a lost completion → outcome_unknown with a hint naming where to look for the Message-ID. */
  async function appendWithHint(s: WriteImapSession, mailbox: string, bytes: Uint8Array, flags: readonly AppendFlag[], hint: string): Promise<AppendResult | null> {
    try {
      return await s.imap.append(mailbox, bytes, flags);
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'outcome_unknown') throw new BridgeError('outcome_unknown', { ...e.detail, hint });
      if (e instanceof BridgeError && e.code === 'not_found') await s.forgetFolders();
      throw e;
    }
  }

  /** Saves `draft` in the Drafts role folder (\Seen \Draft) after consuming the drafts quota. */
  async function storeDraft(s: WriteImapSession, draft: ComposeResult): Promise<MessageId | null> {
    const drafts = await s.roleFolder('drafts');
    await consumeDaily('drafts', 1, capFor(writePolicy(), 'drafts'));
    const appended = await appendWithHint(s, drafts, draft.bytes, ['\\Seen', '\\Draft'], `check Drafts for ${draft.messageIdHeader}`);
    return appended === null ? null : messageIdOrNull(drafts, appended.uidValidity, appended.uid);
  }

  /**
   * After a confirmed SMTP 250: APPEND the submitted bytes to Sent with \Seen, at most once per Message-ID
   * (claimOnce). Best effort: never throws, never causes a re-send; false when the copy could not be confirmed.
   */
  async function saveSentCopy(s: WriteImapSession, sent: ComposeResult): Promise<boolean> {
    try {
      const folder = await s.roleFolder('sent');
      if (!(await state.claimOnce('sent-append', sent.messageIdHeader, SENT_CLAIM_TTL_SEC))) {
        log.warn('upstream', { cid, upstream: 'imap', reason: 'sent_copy_claimed' });
        return false;
      }
      try {
        await s.imap.append(folder, sent.bytes, ['\\Seen']);
        return true;
      } catch (e) {
        // A definite refusal frees the claim; an unknown outcome keeps it (the copy may exist).
        if (!(e instanceof BridgeError && e.code === 'outcome_unknown')) {
          await state.releaseOnce('sent-append', sent.messageIdHeader).catch(() => undefined);
        }
        throw e;
      }
    } catch (e) {
      log.warn('upstream', { cid, upstream: 'imap', reason: 'sent_copy_failed', code: e instanceof BridgeError ? e.code : errName(e) });
      return false;
    }
  }

  /**
   * Defence in depth right before RCPT TO: the gate's list must be non-empty, ≤ maxRecipients, bare normalized,
   * every entry allowlisted by the same policy the gate used (a valid list, draft-only off), and exactly the composed
   * envelope. Anything else → internal, nothing is sent.
   */
  function checkedRecipients(policy: EffectivePolicy, gateRecipients: readonly string[], envelope: readonly string[]): string[] {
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

  async function envelopeOf(mailbox: string, uidValidity: number, m: MessageSummary, withSnippet: boolean): Promise<MailEnvelope> {
    const h = m.header !== null ? await parseHeaderFields(m.header) : null;
    return {
      id: encodeMessageId(mailbox, uidValidity, m.uid),
      folder: mailbox,
      date: h?.date ?? internalDateToIso(m.internalDate),
      from: capAddresses(h?.from ?? [], LIST_ADDRESSES_MAX),
      to: capAddresses(h?.to ?? [], LIST_ADDRESSES_MAX),
      cc: capAddresses(h?.cc ?? [], LIST_ADDRESSES_MAX),
      subject: h?.subject ?? untrusted('', 0),
      snippet: withSnippet && m.snippet !== null ? await snippetFromPartial(m.snippet, LIMITS.snippetChars) : null,
      flags: toMailFlags(m.flags),
      sizeBytes: m.size ?? 0,
      hasAttachments: h?.hasAttachments ?? null,
    };
  }

  // ----- mail_update -----

  async function updateGroup(s: WriteImapSession, mailbox: string, refs: readonly MessageRef[], dest: string | null,
    req: UpdateArgs, out: Map<MessageId, UpdateItem>): Promise<void> {
    const fail = (ref: MessageRef, error: ErrorCode): void => { out.set(ref.id, { id: ref.id, ok: false, newId: null, error }); };
    const sel = await s.imap.select(mailbox);
    const live = refs.filter((ref) => {
      if (ref.uidValidity === sel.uidValidity) return true;
      fail(ref, 'stale_id');
      return false;
    });
    if (live.length === 0) return;
    // UID STORE/MOVE silently skip missing UIDs: find out which messages exist first (BODY.PEEK, changes nothing).
    const present = new Set((await s.imap.fetchSummaries(live.map((r) => r.uid))).map((m) => m.uid));
    const targets = live.filter((ref) => {
      if (present.has(ref.uid)) return true;
      fail(ref, 'not_found');
      return false;
    });
    if (targets.length === 0) return;
    const uids = targets.map((t) => t.uid);
    const plus: StoreFlag[] = [];
    const minus: StoreFlag[] = [];
    if (req.markRead !== undefined) (req.markRead ? plus : minus).push('\\Seen');
    if (req.flagged !== undefined) (req.flagged ? plus : minus).push('\\Flagged');
    if (plus.length > 0) await s.imap.storeFlags(uids, '+', plus);
    if (minus.length > 0) await s.imap.storeFlags(uids, '-', minus);
    if (dest === null || sameFolder(dest, sel.name)) {
      for (const t of targets) out.set(t.id, { id: t.id, ok: true, newId: null, error: null });
      return;
    }
    const moved = await s.imap.move(uids, dest);
    const newUids = new Map(moved.newUids);   // plain [source, destination] pairs from the handle
    const mapped = moved.uidValidity !== null && newUids.size > 0;
    for (const t of targets) {
      const newUid = newUids.get(t.uid);
      // With a COPYUID mapping, a UID it does not list was not moved (it vanished meanwhile).
      if (mapped && newUid === undefined) fail(t, 'not_found');
      else out.set(t.id, { id: t.id, ok: true, newId: messageIdOrNull(dest, moved.uidValidity, newUid), error: null });
    }
  }

  /**
   * Review D-2: nothing may be moved INTO Drafts or Sent. A message planted there (say, an attacker's email dressed up
   * as a draft, with display names posing as addresses, Bcc, Reply-To and attachments) would be taken by the owner for
   * one the bridge wrote — and sent from Apple Mail, past the allowlist and every §9.3 draft guarantee. Decided on the
   * RESOLVED folder, whatever the spelling: the Drafts/Sent role folders (role keyword, MAILBOX_OVERRIDES, SPECIAL-USE,
   * name table, case variants all resolve to them), any folder flagged \Drafts or \Sent, and any folder named like
   * the standard ones. Refused before any quota or write; moves out of those folders are unaffected.
   */
  async function refuseProtectedDestination(s: ImapSession, dest: string, field: 'moveTo' | 'trash' | 'remove'): Promise<void> {
    const view = await s.folders();
    const isRole = PROTECTED_ROLES.some((role) => {
      const r = view.roles[role];
      return r !== null && r !== undefined && sameFolder(r, dest);
    });
    const flagged = view.entries.some((e) => sameFolder(e.name, dest) && e.flags.some((f) => PROTECTED_FLAGS.has(f.toLowerCase())));
    if (!isRole && !flagged && !PROTECTED_NAMES.has(dest.toLowerCase())) return;
    log.warn('gate', { cid, decision: 'refused', reason: 'protected_folder' });
    throw new BridgeError('gate_refused', { reason: 'protected_folder', field, hint: PROTECTED_FOLDER_HINT });
  }

  /**
   * Whether `dest` is a Trash folder, whatever the route (`trash`, or `moveTo` with any spelling): the Trash role
   * folder (role keyword, MAILBOX_OVERRIDES, SPECIAL-USE, name table), any folder flagged \Trash, and any folder named
   * like the standard ones. iCloud empties Trash after about 30 days, so a move there is a delayed deletion.
   */
  async function isTrashDestination(s: ImapSession, dest: string): Promise<boolean> {
    const view = await s.folders();
    const role = view.roles.trash;
    if (role !== null && role !== undefined && sameFolder(role, dest)) return true;
    if (view.entries.some((e) => sameFolder(e.name, dest) && e.flags.some((f) => f.toLowerCase() === TRASH_FLAG))) return true;
    return TRASH_NAMES.has(dest.toLowerCase());
  }

  async function runUpdate(s: WriteImapSession, req: UpdateArgs): Promise<MailUpdateResult> {
    let dest: string | null = null;
    if (req.trash) dest = await s.roleFolder('trash');
    else if (req.moveTo !== undefined) dest = await s.resolveFolder(req.moveTo, 'moveTo');
    if (dest !== null) await refuseProtectedDestination(s, dest, req.trash ? 'trash' : 'moveTo');
    const target = dest;
    const needsMove = target !== null && req.refs.some((ref) => !sameFolder(ref.mailbox, target));
    if (needsMove && !s.imap.hasCapability('MOVE') && !s.imap.hasCapability('UIDPLUS')) {
      throw new BridgeError('unsupported', { reason: 'move_unavailable' });
    }
    // Every message that would land in Trash (one not already there), by either route, counts against the trash cap.
    const toTrash = target !== null && (req.trash || (await isTrashDestination(s, target)))
      ? req.refs.filter((ref) => !sameFolder(ref.mailbox, target)).length
      : 0;
    // All or nothing, before the first write: the general cap, then the trash cap (a refusal moves nothing).
    await consumeDaily('mail-updates', req.refs.length, capFor(writePolicy(), 'mail-updates'));
    if (toTrash > 0) {
      await consumeDaily('mail-trash', toTrash, capFor(writePolicy(), 'mail-trash'), { reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT });
    }

    const out = new Map<MessageId, UpdateItem>();
    let firstFatal: BridgeError | null = null;
    let broken = false;
    for (const [mailbox, refs] of groupByMailbox(req.refs)) {
      if (broken) {
        for (const ref of refs) out.set(ref.id, { id: ref.id, ok: false, newId: null, error: 'upstream_unavailable' });
        continue;
      }
      try {
        await updateGroup(s, mailbox, refs, target, req, out);
      } catch (e) {
        if (!(e instanceof BridgeError)) throw e;
        if (e.code === 'not_found' && e.detail.reason === 'mailbox') await s.forgetFolders();
        for (const ref of refs) if (!out.has(ref.id)) out.set(ref.id, { id: ref.id, ok: false, newId: null, error: e.code });
        if (firstFatal === null && e.code !== 'not_found' && e.code !== 'stale_id' && e.code !== 'outcome_unknown') firstFatal = e;
        if (!s.imap.usable) broken = true;
      }
    }
    const results = req.refs.map((ref): UpdateItem => out.get(ref.id) ?? { id: ref.id, ok: false, newId: null, error: 'internal' });
    if (!results.some((x) => x.ok)) {
      // Nothing was confirmed: report the whole call as such (an ambiguous write first, SEC-38).
      const unknown = results.filter((x) => x.error === 'outcome_unknown').map((x) => x.id);
      if (unknown.length > 0) throw new BridgeError('outcome_unknown', { ids: unknown });
      if (firstFatal !== null) throw firstFatal;
    }
    return { results };
  }

  // ----- mail_update `remove` (owner decisions 43-46) -----

  /**
   * Where `remove` sends mail: the owner's choice (Durable Object, owner page), read only for `remove`, after the
   * write-policy check and before any session. Fails closed: a missing method stays internal{state_method_missing}
   * (GATEWAY-DESIGN §13.4); any other failure, or a value that is neither 'archive' nor 'trash', is
   * internal{state_unavailable}, and nothing moves.
   */
  async function removeSetting(): Promise<MailRemoveTarget> {
    let to: unknown;
    try {
      to = await stateCall(state, 'getMailRemoveDefault');
    } catch (e) {
      // Only stateCall's missing-method error is state_method_missing (the check of src/gateway/account-state.ts, restated).
      const methodMissing = e instanceof BridgeError && e.code === 'internal' && e.detail.reason === 'state_method_missing';
      log.error('internal_error', { cid, reason: methodMissing ? 'state_method_missing' : 'remove_setting_unavailable', errName: errName(e) });
      if (e instanceof BridgeError) throw e;
      throw new BridgeError('internal', { reason: 'state_unavailable' });
    }
    if (to !== 'archive' && to !== 'trash') {
      log.error('internal_error', { cid, reason: 'remove_setting_invalid', errName: typeof to });
      throw new BridgeError('internal', { reason: 'state_unavailable' });
    }
    return to;
  }

  /** The Archive or Trash role folder for `remove`; unresolved (after one fresh LIST) → unsupported with field and hint. */
  async function removeRole(s: WriteImapSession, role: 'archive' | 'trash'): Promise<string> {
    try {
      return await s.roleFolder(role);
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'unsupported' && e.detail.reason === 'folder_role_missing') throw missingRemoveFolder(role);
      throw e;
    }
  }

  function missingRemoveFolder(role: 'archive' | 'trash'): BridgeError {
    return new BridgeError('unsupported', {
      reason: 'folder_role_missing', field: 'remove', hint: role === 'archive' ? REMOVE_ARCHIVE_MISSING_HINT : REMOVE_TRASH_MISSING_HINT,
    });
  }

  /** A Drafts folder: the Drafts role folder, any folder flagged \Drafts, or a folder named "drafts" in any case. */
  function isDraftsIn(view: FolderView, name: string): boolean {
    const role = view.roles.drafts;
    if (role !== null && role !== undefined && sameFolder(role, name)) return true;
    if (view.entries.some((e) => sameFolder(e.name, name) && e.flags.some((f) => f.toLowerCase() === DRAFTS_FLAG))) return true;
    return name.toLowerCase() === 'drafts';
  }

  /** A Trash folder: the Trash role folder, any folder flagged \Trash, or a folder named like the standard ones. */
  function isTrashIn(view: FolderView, name: string): boolean {
    const role = view.roles.trash;
    if (role !== null && role !== undefined && sameFolder(role, name)) return true;
    if (view.entries.some((e) => sameFolder(e.name, name) && e.flags.some((f) => f.toLowerCase() === TRASH_FLAG))) return true;
    return TRASH_NAMES.has(name.toLowerCase());
  }

  /**
   * `remove`, per source folder: a Trash folder stays (already_in_trash); Drafts go to Trash (draft_trashed when the
   * owner chose Archive, trashed when Trash); the Archive folder stays when the owner chose Archive (already_archived);
   * everything else goes to Archive (archived) or Trash (trashed). Every refusal comes before any quota or write; the
   * writes reuse updateGroup unchanged (a group that stays is still selected, checked and flag-updated, never moved).
   */
  async function runRemove(s: WriteImapSession, req: UpdateArgs, setting: MailRemoveTarget): Promise<MailUpdateResult> {
    interface Route { to: 'archive' | 'trash' | null; removal: MailRemoval }
    const groups = groupByMailbox(req.refs);
    let view = await s.folders();
    // Owner decision 45: with Archive chosen, a usable Archive folder is required, whatever the batch holds.
    let archive: string | null = null;
    if (setting === 'archive') {
      archive = await removeRole(s, 'archive');
      view = await s.folders();   // the view roleFolder resolved against (it may have re-listed)
      if (isTrashIn(view, archive)) throw missingRemoveFolder('archive');   // "Archive" must never quietly mean Trash
    }
    const route = (v: FolderView, mailbox: string): Route => {
      if (isTrashIn(v, mailbox)) return { to: null, removal: 'already_in_trash' };
      if (isDraftsIn(v, mailbox)) return { to: 'trash', removal: setting === 'archive' ? 'draft_trashed' : 'trashed' };
      if (setting === 'archive') {
        return archive !== null && sameFolder(mailbox, archive) ? { to: null, removal: 'already_archived' } : { to: 'archive', removal: 'archived' };
      }
      return { to: 'trash', removal: 'trashed' };
    };
    const routeAll = (v: FolderView): Map<string, Route> => new Map([...groups.keys()].map((m) => [m, route(v, m)]));
    let routes = routeAll(view);
    let trash: string | null = null;
    if (setting === 'trash' || [...routes.values()].some((r) => r.to === 'trash')) {
      trash = await removeRole(s, 'trash');
      view = await s.folders();
      if (setting === 'archive') {
        // Finding Trash may have re-listed the folders: re-read Archive and repeat its guard against that listing.
        archive = await removeRole(s, 'archive');
        view = await s.folders();
        if (isTrashIn(view, archive)) throw missingRemoveFolder('archive');
      }
      routes = routeAll(view);
    }
    for (const dest of [archive, trash]) if (dest !== null) await refuseProtectedDestination(s, dest, 'remove');
    const destOf = (r: Route): string | null => (r.to === 'archive' ? archive : r.to === 'trash' ? trash : null);
    const needsMove = [...groups.keys()].some((m) => {
      const dest = destOf(routes.get(m)!);
      return dest !== null && !sameFolder(m, dest);
    });
    if (needsMove && !s.imap.hasCapability('MOVE') && !s.imap.hasCapability('UIDPLUS')) {
      throw new BridgeError('unsupported', { reason: 'move_unavailable' });
    }
    // Only messages that will land in Trash count against the trash cap (one already there never does).
    const toTrash = trash === null ? 0 : req.refs.filter((ref) => routes.get(ref.mailbox)!.to === 'trash' && !sameFolder(ref.mailbox, trash)).length;
    // All or nothing, before the first write: the general cap (every id), then the trash cap.
    await consumeDaily('mail-updates', req.refs.length, capFor(writePolicy(), 'mail-updates'));
    if (toTrash > 0) {
      await consumeDaily('mail-trash', toTrash, capFor(writePolicy(), 'mail-trash'), { reason: TRASH_CAP_REASON, hint: TRASH_CAP_HINT });
    }

    const out = new Map<MessageId, UpdateItem>();
    let firstFatal: BridgeError | null = null;
    let broken = false;
    for (const [mailbox, refs] of groups) {
      if (broken) {
        for (const ref of refs) out.set(ref.id, { id: ref.id, ok: false, newId: null, error: 'upstream_unavailable' });
        continue;
      }
      try {
        await updateGroup(s, mailbox, refs, destOf(routes.get(mailbox)!), req, out);
      } catch (e) {
        if (!(e instanceof BridgeError)) throw e;
        if (e.code === 'not_found' && e.detail.reason === 'mailbox') await s.forgetFolders();
        for (const ref of refs) if (!out.has(ref.id)) out.set(ref.id, { id: ref.id, ok: false, newId: null, error: e.code });
        if (firstFatal === null && e.code !== 'not_found' && e.code !== 'stale_id' && e.code !== 'outcome_unknown') firstFatal = e;
        if (!s.imap.usable) broken = true;
      }
    }
    const results = req.refs.map((ref): UpdateItem => {
      const item = out.get(ref.id) ?? { id: ref.id, ok: false, newId: null, error: 'internal' };
      return { ...item, removal: item.ok ? routes.get(ref.mailbox)!.removal : null };
    });
    if (!results.some((x) => x.ok)) {
      // Nothing was confirmed: report the whole call as such (an ambiguous write first, SEC-38).
      const unknown = results.filter((x) => x.error === 'outcome_unknown').map((x) => x.id);
      if (unknown.length > 0) throw new BridgeError('outcome_unknown', { ids: unknown });
      if (firstFatal !== null) throw firstFatal;
    }
    return { results, removeTo: setting };
  }

  // ----- the service -----

  return {
    listFolders: () => guarded('mail_list_folders', async (): Promise<MailFolder[]> => {
      requireFamily('mail.read');
      return withImapSession(deps, sctx, 'read', async (s) => {
        const view = await s.folders();
        if (view.entries.length > FOLDERS_LISTED_MAX) throw new BridgeError('too_large', { reason: 'too_many_folders', limit: FOLDERS_LISTED_MAX });
        const out: MailFolder[] = [];
        let statusCalls = 0;
        let vanished = false;
        for (const e of view.entries) {
          let messages: number | null = null;
          let unseen: number | null = null;
          if (isSelectable(e) && statusCalls < STATUS_MAX && sctx.deadlineAt - Date.now() > STATUS_RESERVE_MS) {
            statusCalls++;
            try {
              const st = await s.imap.status(e.name);
              messages = st.messages;
              unseen = st.unseen;
            } catch (err) {
              if (!(err instanceof BridgeError) || !s.imap.usable) throw err;
              if (err.code === 'not_found') vanished = true;   // counts stay null; the folder list is re-read next time
            }
          }
          out.push({ name: e.name, role: roleOf(e.name, view.roles), messages, unseen });
        }
        if (vanished) await s.forgetFolders();
        return out;
      });
    }),

    search: (q: MailSearchQuery) => guarded('mail_search', async (): Promise<Page<MailEnvelope>> => {
      requireFamily('mail.read');
      const o = objectArg(q, 'query', SEARCH_KEYS);
      const folder = lineArg(o.folder, 'folder', 200, 1);
      const terms = {
        from: optLine(o.from, 'from', 200), to: optLine(o.to, 'to', 200),
        subject: optLine(o.subject, 'subject', 200), text: optLine(o.text, 'text', 200),
      };
      const since = dateArg(o.since, 'since');
      const before = dateArg(o.before, 'before');
      const unreadOnly = boolArg(o.unreadOnly, 'unreadOnly') === true;
      const flaggedOnly = boolArg(o.flaggedOnly, 'flaggedOnly') === true;
      const limit = intArg(o.limit, 'limit', 1, LIMITS.mailSearchMax);
      const includeSnippets = boolArg(o.includeSnippets, 'includeSnippets');
      if (includeSnippets === undefined) throw invalid('includeSnippets');
      // The cursor binds the criteria (not the page size or the snippet choice).
      const qh = await queryHash({
        folder, ...terms, since, before, unreadOnly: unreadOnly || undefined, flaggedOnly: flaggedOnly || undefined,
      });
      let cursor: { f: string; uv: number; u: number } | null = null;
      if (o.cursor !== undefined) {
        if (typeof o.cursor !== 'string' || !ID_PATTERNS.cursor.test(o.cursor)) throw invalid('cursor');
        const c = decodeCursor(o.cursor, 'mail', qh);
        cursor = { f: String(c.f), uv: Number(c.uv), u: Number(c.u) };
      }
      return withImapSession(deps, sctx, 'read', async (s) => {
        const mailbox = await s.resolveFolder(folder, 'folder');
        if (cursor !== null && !sameFolder(cursor.f, mailbox)) throw invalid('cursor');
        const sel = await examineFolder(s, mailbox, cursor?.uv);
        const criteria: SearchCriteria = {};
        for (const [k, v] of Object.entries(terms)) if (v !== undefined) criteria[k as 'from' | 'to' | 'subject' | 'text'] = v;
        if (since !== undefined) criteria.since = since;
        if (before !== undefined) criteria.before = before;
        if (unreadOnly) criteria.unseen = true;
        if (flaggedOnly) criteria.flagged = true;
        if (cursor !== null) criteria.uidBelow = cursor.u;
        const found = await s.imap.search(criteria, limit);
        const summaries = await s.imap.fetchSummaries(found.uids, includeSnippets ? { snippetBytes: LIMITS.snippetFetchBytes } : {});
        const items: MailEnvelope[] = [];
        for (const m of summaries) items.push(await envelopeOf(sel.name, sel.uidValidity, m, includeSnippets));
        const last = found.uids[found.uids.length - 1];
        const nextCursor = found.more && last !== undefined && last > 1
          ? encodeCursor({ k: 'mail', q: qh, f: sel.name, uv: sel.uidValidity, u: last })
          : null;
        return { items, nextCursor };
      });
    }),

    get: (id: MessageId, o: { maxChars: number }) => guarded('mail_get', async (): Promise<MailMessage> => {
      requireFamily('mail.read');
      const ref = messageIdArg(id, 'id');
      const maxChars = intArg(objectArg(o, 'options', ['maxChars']).maxChars, 'maxChars', 1000, LIMITS.bodyCharsMax);
      return withImapSession(deps, sctx, 'read', async (s) => {
        const sel = await examineRef(s, ref);
        // FLAGS, RFC822.SIZE and INTERNALDATE in one listing FETCH (BODY.PEEK: never sets \Seen).
        const [m] = await s.imap.fetchSummaries([ref.uid]);
        if (m === undefined) throw new BridgeError('not_found');
        const size = m.size ?? (await s.imap.fetchSize(ref.uid));
        if (size === null) throw new BridgeError('not_found');
        const raw = await s.imap.fetchBody(ref.uid, isFullParse(size) ? {} : { partialBytes: LIMITS.partialFetchBytes });
        if (raw === null) throw new BridgeError('not_found');
        const p = await parseMessage(raw, { sizeBytes: size, maxChars });
        const attachments = p.attachments.slice(0, ATTACHMENTS_LISTED_MAX);
        return {
          id: encodeMessageId(sel.name, sel.uidValidity, ref.uid),
          folder: sel.name,
          date: p.date ?? internalDateToIso(m.internalDate),
          from: capAddresses(p.from, GET_ADDRESSES_MAX),
          to: capAddresses(p.to, GET_ADDRESSES_MAX),
          cc: capAddresses(p.cc, GET_ADDRESSES_MAX),
          subject: p.subject,
          snippet: null,
          flags: toMailFlags(m.flags),
          sizeBytes: size,
          hasAttachments: p.attachmentsComplete ? p.attachments.length > 0 : p.attachments.length > 0 ? true : null,
          replyTo: capAddresses(p.replyTo, GET_ADDRESSES_MAX),
          bcc: capAddresses(p.bcc, GET_ADDRESSES_MAX),
          messageIdHeader: p.messageIdHeader,
          inReplyTo: p.inReplyTo,
          body: p.body,
          bodySource: p.bodySource,
          attachments,
          attachmentsComplete: p.attachmentsComplete && p.attachments.length <= ATTACHMENTS_LISTED_MAX,
        };
      });
    }),

    getAttachment: (id: MessageId, index: number, o: { maxChars: number }) => guarded('mail_get_attachment', async (): Promise<AttachmentContent> => {
      requireFamily('mail.read');
      const ref = messageIdArg(id, 'id');
      const idx = intArg(index, 'index', 0, ATTACHMENTS_LISTED_MAX - 1);
      const maxChars = intArg(objectArg(o, 'options', ['maxChars']).maxChars, 'maxChars', 1000, LIMITS.bodyCharsMax);
      return withImapSession(deps, sctx, 'read', async (s) => {
        await examineRef(s, ref);
        const size = await s.imap.fetchSize(ref.uid);
        if (size === null) throw new BridgeError('not_found');
        // Attachments of messages over 4 MiB are not read at all (nothing is fetched).
        if (!isFullParse(size)) throw new BridgeError('too_large', { limit: LIMITS.fullParseMaxBytes });
        const raw = await s.imap.fetchBody(ref.uid);
        if (raw === null) throw new BridgeError('not_found');
        return extractAttachment(raw, idx, { sizeBytes: size, maxChars });
      });
    }),

    update: (r: MailUpdateRequest) => guarded('mail_update', async (): Promise<MailUpdateResult> => {
      requireFamily('mail.write');
      const req = updateArg(r);
      writePolicy();
      if (!req.remove) return withImapSession(deps, sctx, 'write', (s) => runUpdate(s, req));
      // `remove` only: the owner's setting, read after the read-only check and before any session or login.
      const setting = await removeSetting();
      return withImapSession(deps, sctx, 'write', (s) => runRemove(s, req, setting));
    }),

    saveDraft: (r: ComposeRequest) => guarded('mail_draft', async (): Promise<DraftResult> => {
      const { address } = requireFamily('mail.write');
      const req = composeArg(r);
      writePolicy();
      return withImapSession(deps, sctx, 'write', async (s) => {
        await s.roleFolder('drafts');   // fail before any work when there is no Drafts folder
        const orig = await loadOriginal(s, req);
        const draft = compose('draft', address, req, orig, crypto.randomUUID(), deps.now());
        const draftId = await storeDraft(s, draft);
        return { draftId, messageIdHeader: draft.messageIdHeader };
      });
    }),

    send: (r: ComposeRequest) => guarded('mail_send', async (): Promise<SendResult> => {
      const { address } = requireFamily('mail.send');
      const req = composeArg(r);
      // ≥ 1 recipient after defaults (§7 tool 8): without a reply there are no defaults to wait for.
      if (req.to.length + (req.cc?.length ?? 0) + (req.bcc?.length ?? 0) === 0 && req.reply === undefined) throw invalid('to');
      const policy = writePolicy();
      return withImapSession(deps, sctx, 'write', async (s) => {
        await s.folders();
        const orig = await loadOriginal(s, req);
        const uuid = crypto.randomUUID();
        const now = deps.now();
        // The message exactly as it would be submitted; its envelope (To + Cc + Bcc after reply defaults) is what the
        // gate decides on. No recipients at all → invalid_input{to}.
        const sendForm = compose('send', address, req, orig, uuid, now);
        let gate: RecipientGate = decideRecipientsFor(policy, sendForm.envelopeRecipients);
        if (gate.decision === 'send' && !(await sendAllowedToday())) {
          gate = { decision: 'draft', reason: 'daily_send_cap', notAllowlisted: [] };
        }
        if (gate.decision === 'send') {
          const recipients = checkedRecipients(policy, gate.recipients, sendForm.envelopeRecipients);
          try {
            await submitSmtp(deps, sctx, { from: address, recipients, message: sendForm.bytes, messageIdHeader: sendForm.messageIdHeader });
          } catch (e) {
            // The Sent copy is written only after a confirmed 250, so "check Sent" would mislead (P-2).
            if (e instanceof BridgeError && e.code === 'outcome_unknown') {
              throw new BridgeError('outcome_unknown', { ...e.detail, hint: uncertainSendHint(sendForm.messageIdHeader) });
            }
            throw e;
          }
          log.info('upstream', { cid, upstream: 'smtp', reason: 'sent', count: recipients.length });
          const sentCopySaved = await saveSentCopy(s, sendForm);
          return { disposition: 'sent', gate: { decision: 'send', recipients }, messageIdHeader: sendForm.messageIdHeader, draftId: null, sentCopySaved };
        }
        // Saved as a draft instead of sent (the Bcc header is kept so the owner sees every intended recipient).
        const draft = compose('draft', address, req, orig, uuid, now);
        const draftId = await storeDraft(s, draft);
        return { disposition: 'draft', gate, messageIdHeader: draft.messageIdHeader, draftId, sentCopySaved: null };
      });
    }),
  };
}
